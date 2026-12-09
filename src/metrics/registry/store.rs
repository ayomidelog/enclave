use super::*;

impl Metrics {
    pub(crate) fn record_lease(&self, event: &'static str) {
        *self
            .leases
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(event)
            .or_insert(0) += 1;
    }

    pub(crate) fn record_enqueue(&self, class: &'static str) {
        if self.queue(class).fetch_add(1, Ordering::Relaxed) == 0 {
            self.queue_oldest
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .insert(class, Instant::now());
        }
    }

    pub(crate) fn record_dequeue(&self, class: &'static str) {
        let depth = self.queue(class);
        let mut current = depth.load(Ordering::Relaxed);
        while current > 0 {
            match depth.compare_exchange(current, current - 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => {
                    if current == 1 {
                        self.queue_oldest
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .remove(&class);
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn record_removed(&self, class: &'static str, count: usize) {
        if count == 0 {
            return;
        }
        let depth = self.queue(class);
        let mut current = depth.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_sub(count as i64).max(0);
            match depth.compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => {
                    if next == 0 {
                        self.queue_oldest
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .remove(&class);
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn oldest_ms(&self) -> [(&'static str, Option<u64>); 3] {
        let oldest = self
            .queue_oldest
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        ["control", "transfer", "exec"].map(|class| {
            (
                class,
                oldest.get(class).map(|at| at.elapsed().as_millis() as u64),
            )
        })
    }

    pub(crate) fn record_progress(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as u64)
            .unwrap_or(0);
        self.last_progress_ms.store(now, Ordering::Relaxed);
    }

    pub(crate) fn last_progress(&self) -> Option<u64> {
        match self.last_progress_ms.load(Ordering::Relaxed) {
            0 => None,
            millis => Some(millis),
        }
    }
}

impl Metrics {
    pub(crate) fn record_operation(&self, kind: &str, result: &str, duration: Duration) {
        let mut operations = self
            .operations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let stats = operations.entry(kind.to_string()).or_default();
        *stats.results.entry(result.to_string()).or_default() += 1;
        stats.latency.observe(duration.as_secs_f64());
    }

    pub(crate) fn record_plugin(&self, plugin: &str, outcome: &str, duration: Duration) {
        let mut plugins = self
            .plugins
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let stats = plugins.entry(plugin.to_string()).or_default();
        *stats.outcomes.entry(outcome.to_string()).or_default() += 1;
        stats.duration.observe(duration.as_secs_f64());
    }

    pub(crate) fn change_project_depth(&self, project: &str, class: &'static str, delta: i64) {
        let mut depths = self
            .project_depths
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let key = (project.to_string(), class);
        let current = depths.get(&key).copied().unwrap_or(0) as i64;
        let next = (current + delta).max(0) as u64;
        if next == 0 {
            depths.remove(&key);
        } else {
            depths.insert(key, next);
        }
    }

    fn queue(&self, class: &'static str) -> &AtomicI64 {
        match class {
            "control" => &self.control_depth,
            "transfer" => &self.transfer_depth,
            _ => &self.exec_depth,
        }
    }

    pub(crate) fn record_network_decision(
        &self,
        project: &str,
        workspace: &str,
        tier: &str,
        verdict: &str,
        reason: &str,
        rule_id: Option<&str>,
    ) {
        let mut decisions = self
            .network_decisions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *decisions
            .entry((
                project.to_string(),
                workspace.to_string(),
                tier.to_string(),
                verdict.to_string(),
                reason.to_string(),
            ))
            .or_default() += 1;
        drop(decisions);
        if let Some(rule) = rule_id {
            let mut hits = self
                .network_rule_hits
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *hits
                .entry((project.to_string(), workspace.to_string(), rule.to_string()))
                .or_default() += 1;
        }
    }

    pub(crate) fn record_network_dns(
        &self,
        project: &str,
        workspace: &str,
        result: &str,
        latency: Option<Duration>,
    ) {
        let mut dns = self
            .network_dns
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let stats = dns
            .entry((project.to_string(), workspace.to_string()))
            .or_default();
        *stats.results.entry(result.to_string()).or_default() += 1;
        if let Some(latency) = latency {
            stats.latency.observe(latency.as_secs_f64());
        }
    }

    pub(crate) fn record_network_flows_revoked(&self, workspace: &str, count: u64) {
        if count == 0 {
            return;
        }
        let mut revoked = self
            .network_flows_revoked
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *revoked.entry(workspace.to_string()).or_default() += count;
    }
}
