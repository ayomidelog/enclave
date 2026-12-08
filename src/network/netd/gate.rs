use super::*;

/// The daemon side of the narrow set-insertion channel.
///
/// `netd` holds no `CAP_NET_ADMIN`: every T1 set insertion round-trips
/// here, where the daemon validates the workspace, the policy generation,
/// the rate, and the capacity before running one `nft add element`. The
/// production gate lives in a global; the logic takes `&mut` so tests
/// drive their own gate without touching supervision state.
pub(crate) struct InsertionGate {
    /// Policy most recently pushed per workspace IP.
    pub(crate) applied: HashMap<IpAddr, AppliedInfo>,
    /// Installed snapshot versions and their interceptable URL hosts.
    pub(crate) snapshots: HashMap<(String, String), Vec<String>>,
    /// State dir recorded by the first push or install. One daemon
    /// owns one state dir, so removals (which carry no path) reuse
    /// it for the issuer refresh instead of threading it through
    /// every teardown caller.
    pub(crate) state_dir: Option<PathBuf>,
    pub(crate) buckets: HashMap<IpAddr, Bucket>,
    /// Entries admitted per IP since the policy was (re)applied, split
    /// by family for the ipset gauges, decaying over one max-TTL window:
    /// kernel entries expire unseen by this counter, so a monotonic count
    /// would refuse every insertion after 65k lifetime admissions until
    /// the next apply. Decay is fail-closed early (full count at window
    /// start) and reaches zero only once every entry in the window must
    /// have expired (insertion TTLs clamp to MAX_INSERT_TTL_SECS).
    pub(crate) counts: HashMap<IpAddr, CountWindow>,
    capacity_events: HashMap<IpAddr, Instant>,
}

/// What one workspace currently enforces: the generation `netd` must
/// quote, the rule and allow-list ids in generator order for set
/// attribution, and the interceptable URL hosts feeding the issuing
/// intermediate's name constraints.
pub(crate) struct AppliedInfo {
    pub(crate) generation: u64,
    pub(crate) rule_ids: Vec<String>,
    pub(crate) list_ids: Vec<String>,
    pub(crate) url_hosts: Vec<String>,
    /// Owning project: interception issuers refresh per project, so
    /// each project's intermediate constrains to its own hosts.
    pub(crate) project: String,
    /// Pinned workspace netns for privileged dials and binds. The fd
    /// pins the namespace against pid reuse; `None` (DNS-only push,
    /// dead runtime) refuses dials until a push pins one.
    pub(crate) netns: Option<Arc<std::fs::File>>,
}

/// Where one insertion lands: the shared default sets, a rule's
/// per-rule sets, or an allow-list's per-list sets.
enum InsertSets {
    Shared,
    Rule(usize),
    List(usize),
}

pub(crate) struct Bucket {
    pub(crate) tokens: f64,
    pub(crate) last: Instant,
}

/// Admission counts within one decay window, split by family.
#[derive(Debug, Clone)]
pub(crate) struct CountWindow {
    pub(crate) v4: u64,
    pub(crate) v6: u64,
    pub(crate) started: Instant,
}

impl CountWindow {
    fn new(now: Instant) -> Self {
        Self {
            v4: 0,
            v6: 0,
            started: now,
        }
    }

    /// Counts still chargeable at `now`: linear decay over the max-TTL
    /// window. Entries admitted late in the window may be decayed early
    /// (their TTL could be the max), which errs toward admitting; the
    /// kernel's own set size caps the true held set regardless.
    pub(crate) fn held_at(&self, now: Instant) -> u64 {
        self.decayed_at(now).0 + self.decayed_at(now).1
    }

    fn decayed_at(&self, now: Instant) -> (u64, u64) {
        let window = Duration::from_secs(MAX_INSERT_TTL_SECS);
        let elapsed = now.duration_since(self.started).min(window);
        let remaining = window - elapsed;
        let decayed = |count: u64| -> u64 {
            // ceil(count * remaining / window), overflow-safe via u128: at
            // window start the full count is chargeable, and any remainder
            // counts until the window fully elapses.
            let numerator = count as u128 * remaining.as_nanos();
            let denominator = window.as_nanos();
            numerator.div_ceil(denominator) as u64
        };
        (decayed(self.v4), decayed(self.v6))
    }
}

impl InsertionGate {
    pub(crate) fn new() -> Self {
        Self {
            applied: HashMap::new(),
            snapshots: HashMap::new(),
            state_dir: None,
            buckets: HashMap::new(),
            counts: HashMap::new(),
            capacity_events: HashMap::new(),
        }
    }

    pub(crate) fn set_applied(&mut self, workspace: IpAddr, info: AppliedInfo) {
        self.applied.insert(workspace, info);
        self.buckets.remove(&workspace);
        self.counts.remove(&workspace);
    }

    /// Per-project hosts any live policy may intercept, each with the
    /// installed snapshot URL hosts added. Snapshots install globally
    /// (one version serves every project), so every project's union
    /// carries them: a safe superset, matching the old global union's
    /// tightness. Each project's intermediate constrains to its set.
    pub(crate) fn issuer_unions(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        let mut unions: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for applied in self.applied.values() {
            unions
                .entry(applied.project.clone())
                .or_default()
                .extend(applied.url_hosts.iter().cloned());
        }
        let snapshot_hosts: Vec<String> = self
            .snapshots
            .values()
            .flat_map(|hosts| hosts.iter().cloned())
            .collect();
        for union in unions.values_mut() {
            union.extend(snapshot_hosts.iter().cloned());
            union.sort();
            union.dedup();
        }
        unions
    }

    pub(crate) fn clear(&mut self, workspace: IpAddr) {
        self.applied.remove(&workspace);
        self.buckets.remove(&workspace);
        self.counts.remove(&workspace);
        self.capacity_events.remove(&workspace);
    }

    pub(crate) fn check_generation(
        &self,
        workspace: IpAddr,
        generation: u64,
    ) -> Result<(), Refusal> {
        match self.applied.get(&workspace) {
            None => Err(Refusal::UnknownWorkspace),
            Some(applied) if applied.generation == generation => Ok(()),
            Some(_) => Err(Refusal::StaleGeneration),
        }
    }

    /// Push-side generation gate: a push older than the last one sent
    /// for the workspace refuses, so a slow channel-move re-push can
    /// never land after a newer apply and regress `netd`'s table (and
    /// the insertion mapping with it). Equal generations pass: repushes
    /// and consumer re-applies re-send the current document.
    pub(crate) fn check_push(&self, workspace: IpAddr, generation: u64) -> Result<(), Refusal> {
        match self.applied.get(&workspace) {
            None => Ok(()),
            Some(applied) if generation >= applied.generation => Ok(()),
            Some(_) => Err(Refusal::StaleGeneration),
        }
    }

    /// Map `netd`'s rule attribution to its sets. `None` (the decision
    /// came from the default) maps to the shared default sets;
    /// `list:<reference>` maps to that allow-list's sets; anything
    /// unapplied refuses.
    fn insert_target(&self, workspace: IpAddr, rule: Option<&str>) -> Result<InsertSets, Refusal> {
        let Some(rule) = rule else {
            return Ok(InsertSets::Shared);
        };
        let Some(applied) = self.applied.get(&workspace) else {
            return Err(Refusal::UnknownWorkspace);
        };
        if let Some(index) = applied.rule_ids.iter().position(|id| id == rule) {
            return Ok(InsertSets::Rule(index));
        }
        if let Some(index) = applied.list_ids.iter().position(|id| id == rule) {
            return Ok(InsertSets::List(index));
        }
        Err(Refusal::UnknownRule)
    }

    pub(crate) fn consume_rate(&mut self, workspace: IpAddr) -> Result<(), Refusal> {
        let now = Instant::now();
        let bucket = self.buckets.entry(workspace).or_insert(Bucket {
            tokens: INSERT_BURST,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * INSERT_RATE_PER_SEC).min(INSERT_BURST);
        bucket.last = now;
        if bucket.tokens < 1.0 {
            return Err(Refusal::RateLimited);
        }
        bucket.tokens -= 1.0;
        Ok(())
    }

    pub(crate) fn check_cap(&self, workspace: IpAddr, addrs: usize) -> Result<(), Refusal> {
        if Self::held(&self.counts, workspace) + addrs as u64 > SET_CAP_PER_WORKSPACE {
            return Err(Refusal::AtCapacity);
        }
        Ok(())
    }

    pub(crate) fn held(counts: &HashMap<IpAddr, CountWindow>, workspace: IpAddr) -> u64 {
        counts
            .get(&workspace)
            .map(|window| window.held_at(Instant::now()))
            .unwrap_or(0)
    }

    pub(crate) fn commit(&mut self, workspace: IpAddr, addrs: &[IpAddr]) {
        let now = Instant::now();
        let slot = self
            .counts
            .entry(workspace)
            .or_insert_with(|| CountWindow::new(now));
        // A fully decayed window restarts from zero instead of carrying a
        // long-dead attribution into the next hour.
        if now.duration_since(slot.started) >= Duration::from_secs(MAX_INSERT_TTL_SECS) {
            *slot = CountWindow::new(now);
        }
        // One insertion batch counts each address once: duplicates in the
        // same request refresh the kernel TTL but must not double-charge.
        let mut seen = std::collections::HashSet::new();
        for addr in addrs {
            if !seen.insert(*addr) {
                continue;
            }
            match addr {
                IpAddr::V4(_) => slot.v4 += 1,
                IpAddr::V6(_) => slot.v6 += 1,
            }
        }
    }

    /// Whether a capacity event for this workspace is due (throttled).
    pub(crate) fn capacity_event_due(&mut self, workspace: IpAddr) -> bool {
        let now = Instant::now();
        match self.capacity_events.get(&workspace) {
            Some(last) if now.duration_since(*last) < CAPACITY_EVENT_INTERVAL => false,
            _ => {
                self.capacity_events.insert(workspace, now);
                true
            }
        }
    }
}

/// Where an admitted insertion executes: the workspace netns by pid.
pub(crate) struct InsertTarget {
    pub(crate) sandbox: String,
    pub(crate) workspace: String,
    pub(crate) pid: u32,
}

/// Executes one admitted insertion: pid, v4/v6 sets, addresses, ttl,
/// comment.
pub(crate) type InsertExec<'a> = &'a dyn Fn(u32, &str, &str, &[IpAddr], u64, &str) -> Result<()>;

/// One validated insertion: workspace, generation, name, rule, addresses.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_insert(
    gate: &mut InsertionGate,
    workspace_ip: IpAddr,
    generation: u64,
    name: &str,
    rule: Option<&str>,
    addrs: &[IpAddr],
    ttl_secs: u64,
    lookup: &dyn Fn(IpAddr) -> Option<InsertTarget>,
    exec: InsertExec<'_>,
) -> (bool, Option<String>) {
    if addrs.is_empty() {
        return (true, None);
    }
    if addrs.len() > MAX_ADDRS_PER_REQUEST {
        return (false, Some(Refusal::Oversized.reason().to_string()));
    }
    if let Err(refusal) = gate.check_generation(workspace_ip, generation) {
        return (false, Some(refusal.reason().to_string()));
    }
    let target_sets = match gate.insert_target(workspace_ip, rule) {
        Ok(target) => target,
        Err(refusal) => return (false, Some(refusal.reason().to_string())),
    };
    let Some(target) = lookup(workspace_ip) else {
        return (false, Some(Refusal::UnknownWorkspace.reason().to_string()));
    };
    if let Err(refusal) = gate.consume_rate(workspace_ip) {
        tracing::warn!("insertion rate exceeded for workspace {workspace_ip}");
        return (false, Some(refusal.reason().to_string()));
    }
    if let Err(refusal) = gate.check_cap(workspace_ip, addrs.len()) {
        if gate.capacity_event_due(workspace_ip) {
            publish_capacity_event(&target, InsertionGate::held(&gate.counts, workspace_ip));
        }
        return (false, Some(refusal.reason().to_string()));
    }
    let ttl = ttl_secs.clamp(1, MAX_INSERT_TTL_SECS);
    let (set_v4, set_v6) = match target_sets {
        InsertSets::Shared => crate::network::nftgen::insertion_sets(None),
        InsertSets::Rule(index) => crate::network::nftgen::insertion_sets(Some(index)),
        InsertSets::List(index) => crate::network::nftgen::list_insertion_sets(index),
    };
    let comment = format!("{name} {}", rule.unwrap_or("default"));
    if let Err(error) = exec(target.pid, &set_v4, &set_v6, addrs, ttl, &comment) {
        tracing::warn!("nft insertion for {workspace_ip} failed: {error:#}");
        return (false, Some(format!("nft insertion failed: {error:#}")));
    }
    gate.commit(workspace_ip, addrs);
    (true, None)
}

/// Resolve a workspace IP to its owning project through the registry.
/// Unknown addresses (stale pushes for dead workspaces) read as the
/// default project: the push still lands, under the default CA.
pub(crate) fn resolve_project(state_dir: &Path, workspace_ip: IpAddr) -> String {
    let wanted = workspace_ip.to_string();
    crate::registry::with_registry(state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.assigned_ip.as_deref() == Some(wanted.as_str()) {
                    hit = Some(crate::project::sandbox_project(&sandbox.metadata));
                    break;
                }
            }
        }
        Ok(hit)
    })
    .map_err(|error| {
        tracing::warn!("project resolution for {workspace_ip} failed, defaulting: {error:#}");
        error
    })
    .ok()
    .flatten()
    .unwrap_or_else(|| crate::project::DEFAULT_PROJECT.to_string())
}

/// Resolve a querier IP to its running workspace, mirroring the legacy
/// proxy's source-IP attribution: the registry names the address holder.
pub(crate) fn resolve_insertion_target(
    state_dir: &Path,
    workspace_ip: IpAddr,
) -> Option<InsertTarget> {
    let wanted = workspace_ip.to_string();
    match crate::registry::with_registry(state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.assigned_ip.as_deref() == Some(wanted.as_str()) {
                    // A stale duplicate-IP record with no runtime must not
                    // shadow the live holder: keep scanning for a
                    // pid-bearing match (HashMap order is arbitrary).
                    if let Some(pid) = workspace.runtime_pid {
                        hit = Some(InsertTarget {
                            sandbox: sandbox.metadata.name.clone(),
                            workspace: workspace.name.clone(),
                            pid,
                        });
                    }
                }
            }
            if hit.is_some() {
                break;
            }
        }
        Ok(hit)
    }) {
        Ok(hit) => hit,
        Err(error) => {
            tracing::warn!("insertion target resolution for {workspace_ip} failed: {error:#}");
            None
        }
    }
}

/// Execute one admitted insertion against the workspace netns.
pub(crate) fn exec_insertion(
    pid: u32,
    set_v4: &str,
    set_v6: &str,
    addrs: &[IpAddr],
    ttl_secs: u64,
    comment: &str,
) -> Result<()> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        match addr {
            IpAddr::V4(addr) => v4.push(*addr),
            IpAddr::V6(addr) => v6.push(*addr),
        }
    }
    crate::network::nft::admit_addrs(pid, set_v4, set_v6, &v4, &v6, ttl_secs, comment)
}

pub(crate) fn publish_capacity_event(target: &InsertTarget, held: u64) {
    let broker = lock().broker.clone();
    let Some(broker) = broker else {
        return;
    };
    broker.publish(
        enclave_protocol::EventType::NetworkSetCapacityHigh,
        Some(target.sandbox.clone()),
        Some(target.workspace.clone()),
        None,
        serde_json::json!({ "held": held, "cap": SET_CAP_PER_WORKSPACE }),
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    UnknownWorkspace,
    StaleGeneration,
    UnknownRule,
    RateLimited,
    AtCapacity,
    Oversized,
}

impl Refusal {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::UnknownWorkspace => "no policy applied for this workspace",
            Self::StaleGeneration => "insertion is for a superseded policy generation",
            Self::UnknownRule => "insertion names a rule the applied policy does not know",
            Self::RateLimited => "insertion rate exceeded",
            Self::AtCapacity => "workspace T1 set is at capacity",
            Self::Oversized => "insertion carries too many addresses",
        }
    }
}

static GATE: OnceLock<Mutex<InsertionGate>> = OnceLock::new();

fn gate() -> &'static Mutex<InsertionGate> {
    GATE.get_or_init(|| Mutex::new(InsertionGate::new()))
}

pub(crate) fn gate_lock() -> std::sync::MutexGuard<'static, InsertionGate> {
    gate().lock().unwrap_or_else(|error| error.into_inner())
}

/// The project's current interceptable hosts for CA rotation
/// re-signing. Empty when nothing is pushed.
pub(crate) fn project_url_hosts(project: &str) -> Vec<String> {
    gate_lock()
        .issuer_unions()
        .get(project)
        .cloned()
        .unwrap_or_default()
}

/// Held insertion counts per workspace IP, split by family, for the
/// ipset gauges. Over-counts like the gate (fail-closed); entries the
/// kernel expired still read until the next apply resets the counter.
pub(crate) fn insertion_counts() -> Vec<(IpAddr, u64, u64)> {
    let now = Instant::now();
    gate_lock()
        .counts
        .iter()
        .map(|(ip, window)| {
            let (v4, v6) = window.decayed_at(now);
            (*ip, v4, v6)
        })
        .collect()
}
