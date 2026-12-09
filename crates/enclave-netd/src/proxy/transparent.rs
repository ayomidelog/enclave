use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::Reason;
use enclave_netpolicy::name::{normalize_name, NormalizedName};
use enclave_netpolicy::peek::Peeked;
use enclave_netpolicy::policy::Mode;
use enclave_netpolicy::rule::{EnforcementLevel, Protocol};

use super::super::enforce::WorkspacePolicy;
use super::super::record::RecordVerdict;

use super::filter::splice;
use super::outcome::{answer_deny, decide_connection, host_name, peek_client};
use super::tls::intercept_decision;
use super::types::{
    ConnGuard, DenyHow, FlowGuard, Intercept, ProxyMode, Shared, T3Outcome, T3Verdict,
};
/// The pre-NAT destination, recovered from conntrack. The query
/// succeeds even when the socket was never NATed, returning the local
/// address (proven live: direct dials report the listener itself), so
/// callers compare against `local_addr`: equal means direct, different
/// means REDIRECTed. `None` only on query failure.
pub(crate) fn original_dst(stream: &TcpStream) -> Option<SocketAddr> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    const SOL_IPV6: libc::c_int = 41;
    unsafe {
        let mut addr: libc::sockaddr_storage = std::mem::zeroed();
        let mut length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // v4 first (the common REDIRECT shape); a non-AF_INET result on a
        // v6 socket falls through to the v6 query below instead of
        // misclassifying the flow as an explicit direct dial.
        if libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_storage as *mut libc::c_void,
            &mut length,
        ) == 0
            && addr.ss_family as libc::c_int == libc::AF_INET
        {
            let sin = &*(&addr as *const libc::sockaddr_storage as *const libc::sockaddr_in);
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            return Some(SocketAddr::new(IpAddr::V4(ip), port));
        }
        let mut addr6: libc::sockaddr_storage = std::mem::zeroed();
        let mut length6 = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if libc::getsockopt(
            stream.as_raw_fd(),
            SOL_IPV6,
            SO_ORIGINAL_DST,
            &mut addr6 as *mut libc::sockaddr_storage as *mut libc::c_void,
            &mut length6,
        ) != 0
        {
            return None;
        }
        if addr6.ss_family as libc::c_int != libc::AF_INET6 {
            return None;
        }
        let sin6 = &*(&addr6 as *const libc::sockaddr_storage as *const libc::sockaddr_in6);
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Some(SocketAddr::new(IpAddr::V6(ip), port))
    }
}

/// Timeout for the upstream TCP connect.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

impl Shared {
    pub(crate) fn serve_conn(&self, client: TcpStream, peer: SocketAddr, workspace: IpAddr) {
        let Some(policy) = self.policy_for(&workspace) else {
            eprintln!("netd: proxy connection from {workspace} with no policy; closing");
            return;
        };
        let _guard = match ConnGuard::acquire(&self.counts, &self.stats, workspace) {
            Some(guard) => guard,
            None => {
                self.emit(self.record(
                    &policy,
                    RecordVerdict::Deny,
                    Reason::Capacity,
                    None,
                    None,
                    None,
                    None,
                    None,
                    peer.ip(),
                ));
                return;
            }
        };
        // Provenance picks the mode: REDIRECTed traffic's pre-NAT
        // destination differs from the local address (transparent);
        // direct dials report the listener itself (explicit, when the
        // policy enables it, refused before the peek so a disabled
        // mode fails fast).
        let original = original_dst(&client).filter(|orig| Some(*orig) != client.local_addr().ok());
        if original.is_none() && !policy.compiled.policy.tls.explicit_proxy {
            eprintln!(
                "netd: direct proxy connection from {workspace} with explicit mode off; closing"
            );
            self.emit(self.record(
                &policy,
                RecordVerdict::Deny,
                Reason::Default,
                Some("default".to_string()),
                None,
                None,
                None,
                None,
                peer.ip(),
            ));
            self.bump(|stats| stats.proxy_denied += 1);
            return;
        }
        let (peeked, prefix) = match peek_client(&client, peer) {
            Ok(found) => found,
            Err(prefix) => {
                // Handshake deadline: enforce refuses (nothing to decide
                // on); observe-only modes splice blind, flushing whatever
                // the peek consumed first. Direct dials have nowhere to
                // splice to, so they refuse in every mode.
                let Some(dst) = original else {
                    self.emit(self.record(
                        &policy,
                        RecordVerdict::Deny,
                        Reason::Capacity,
                        None,
                        None,
                        None,
                        None,
                        None,
                        peer.ip(),
                    ));
                    self.bump(|stats| stats.proxy_denied += 1);
                    return;
                };
                if policy.compiled.policy.mode == Mode::Enforce {
                    self.emit(self.record(
                        &policy,
                        RecordVerdict::Deny,
                        Reason::Capacity,
                        None,
                        None,
                        None,
                        None,
                        Some(dst),
                        peer.ip(),
                    ));
                    self.bump(|stats| stats.proxy_denied += 1);
                    return;
                }
                self.emit(self.record(
                    &policy,
                    RecordVerdict::WouldDeny,
                    Reason::Capacity,
                    None,
                    None,
                    None,
                    None,
                    Some(dst),
                    peer.ip(),
                ));
                self.splice_uninspected(client, &policy, workspace, dst, peer, prefix);
                return;
            }
        };
        match original {
            Some(dst) => {
                self.serve_transparent(client, policy, peer, workspace, dst, peeked, prefix);
            }
            None => self.serve_explicit(client, policy, peer, workspace, peeked, prefix),
        }
    }

    /// One REDIRECTed connection: decide by SNI/Host against the
    /// workspace policy, then splice upstream or answer the denial.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn serve_transparent(
        &self,
        client: TcpStream,
        policy: Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        original: SocketAddr,
        peeked: Peeked,
        prefix: Vec<u8>,
    ) {
        let mut outcome = decide_connection(
            &policy.compiled.policy,
            policy.host_local_allowed,
            &peeked,
            &original,
            &*self.snapshots,
        );
        // SNI/IP consistency (opt-in): a named allow whose destination
        // the resolver never observed for this name is spoofed. The
        // lookup re-normalizes from the peek (the record keeps the raw
        // form); an unnormalizable name fails closed as unobserved.
        // Mismatch denies (or logs) per action; soft modes splice with
        // `would_deny` instead of refusing.
        let observed_name = match &peeked {
            Peeked::Tls(hello) => hello
                .sni
                .as_deref()
                .and_then(|sni| normalize_name(sni).ok()),
            Peeked::Http(request) => request
                .host
                .as_deref()
                .and_then(host_name)
                .and_then(|bare| normalize_name(&bare).ok()),
            _ => None,
        };
        let unobserved = match observed_name {
            Some(name) => !self
                .observed
                .contains(workspace, name.as_str(), original.ip()),
            None => true,
        };
        if matches!(outcome.verdict, T3Verdict::Splice)
            && matches!(outcome.record, RecordVerdict::Allow)
            && outcome.name.is_some()
            && policy.compiled.policy.tls.verify_sni_ip
            && unobserved
        {
            let action = policy
                .compiled
                .policy
                .tls
                .resolve_mismatch(policy.compiled.policy.effective_default());
            let soft = policy.compiled.policy.mode != Mode::Enforce;
            if action == enclave_netpolicy::policy::MismatchAction::Deny && !soft {
                outcome.verdict = T3Verdict::Deny(match &peeked {
                    Peeked::Tls(_) => DenyHow::for_tls(&policy.compiled.policy),
                    Peeked::Http(request) => DenyHow::for_http(
                        &policy.compiled.policy,
                        &request.method,
                        request.host.as_deref().unwrap_or_default(),
                        &request.target,
                    ),
                    _ => DenyHow::Close,
                });
                outcome.record = RecordVerdict::Deny;
                outcome.reason = Reason::SniIpMismatch;
            } else if action == enclave_netpolicy::policy::MismatchAction::Deny {
                outcome.record = RecordVerdict::WouldDeny;
                outcome.reason = Reason::SniIpMismatch;
            } else {
                outcome.reason = Reason::SniIpMismatch;
            }
        }
        let T3Outcome {
            verdict,
            record,
            reason,
            rule_id,
            layer,
            name,
            method,
        } = outcome;
        self.emit(self.record(
            &policy,
            record,
            reason,
            rule_id.clone(),
            layer,
            name,
            method,
            Some(original),
            peer.ip(),
        ));
        match verdict {
            T3Verdict::Splice => {
                self.bump(|stats| stats.proxied += 1);
                // Url enforcement filters request by request (T4):
                // plaintext directly, TLS through interception.
                if policy.compiled.policy.enforcement >= EnforcementLevel::Url {
                    if let Peeked::Http(request) = &peeked {
                        if !request.method.eq_ignore_ascii_case("connect") {
                            self.filter_http(client, &policy, peer, workspace, original, prefix);
                            return;
                        }
                    }
                    if let Peeked::Tls(hello) = &peeked {
                        let name_or_ip = hello
                            .sni
                            .clone()
                            .unwrap_or_else(|| original.ip().to_string());
                        match intercept_decision(
                            self.interception(policy.as_ref()).as_deref(),
                            &policy.compiled.policy,
                            hello,
                        ) {
                            Intercept::Go(name) => {
                                self.intercept_tls(
                                    client, &policy, peer, workspace, original, &name, prefix,
                                );
                                return;
                            }
                            Intercept::Deny(reason)
                                if policy.compiled.policy.mode != Mode::Enforce =>
                            {
                                // Soft modes observe: record what would
                                // happen, then splice like T3 did.
                                self.emit(self.record(
                                    &policy,
                                    RecordVerdict::WouldDeny,
                                    reason,
                                    None,
                                    None,
                                    Some(name_or_ip),
                                    None,
                                    Some(original),
                                    peer.ip(),
                                ));
                            }
                            Intercept::Deny(reason) => {
                                self.emit(self.record(
                                    &policy,
                                    RecordVerdict::Deny,
                                    reason,
                                    None,
                                    None,
                                    Some(name_or_ip),
                                    None,
                                    Some(original),
                                    peer.ip(),
                                ));
                                self.bump(|stats| stats.proxy_denied += 1);
                                answer_deny(
                                    client,
                                    DenyHow::for_tls(&policy.compiled.policy),
                                    &policy,
                                    None,
                                    None,
                                );
                                return;
                            }
                            Intercept::Splice => {}
                        }
                    }
                }
                self.splice(client, &policy, workspace, original, peer, prefix);
            }
            T3Verdict::Deny(how) => {
                self.bump(|stats| stats.proxy_denied += 1);
                answer_deny(client, how, &policy, rule_id.as_deref(), layer);
            }
        }
    }

    /// Resolve `name` as the workspace, returning dialable addresses.
    /// The query runs through the enforcer in-process with the
    /// workspace's identity: T2 decides, collapses, inserts, and logs
    /// it exactly as if the workload had asked, with no namespace
    /// join and no UDP round trip. Empty on any failure.
    pub(crate) fn stub_resolve(
        &self,
        policy: &Arc<WorkspacePolicy>,
        workspace: IpAddr,
        name: &NormalizedName,
        port: u16,
    ) -> Vec<SocketAddr> {
        let mut addrs = self.stub_query(policy, workspace, name, super::super::dns_wire::RTYPE_A);
        if policy.ipv6_egress {
            addrs.extend(self.stub_query(
                policy,
                workspace,
                name,
                super::super::dns_wire::RTYPE_AAAA,
            ));
        }
        // A sinkhole answer means T2 denied: refuse without dialing
        // the operator's sinkhole.
        let sinkholed = !addrs.is_empty()
            && policy
                .compiled
                .policy
                .dns
                .sinkhole_address
                .is_some_and(|sink| addrs.iter().all(|addr| addr.ip() == sink));
        if sinkholed {
            return Vec::new();
        }
        for addr in &mut addrs {
            addr.set_port(port);
        }
        addrs
    }

    /// One synthetic query through the enforcer in-process, returning
    /// dialable addresses for `rtype`. Empty on any failure.
    pub(crate) fn stub_query(
        &self,
        policy: &Arc<WorkspacePolicy>,
        workspace: IpAddr,
        name: &NormalizedName,
        rtype: u16,
    ) -> Vec<SocketAddr> {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u16;
        let query = match rtype {
            super::super::dns_wire::RTYPE_AAAA => {
                super::super::dns_wire::build_aaaa_query(name.as_str(), id)
            }
            _ => super::super::dns_wire::build_a_query(name.as_str(), id),
        };
        let query = match query {
            Some(query) => query,
            None => return Vec::new(),
        };
        // Port zero: cache, collapse, and observation keys use the IP
        // only, so the synthetic peer attributes exactly like the real
        // workload query would.
        let peer = SocketAddr::new(workspace, 0);
        let response =
            match self
                .enforcer
                .handle(&query, peer, Protocol::Udp, &self.upstreams, policy)
            {
                Some(response) => response,
                None => return Vec::new(),
            };
        super::super::dns_wire::parse_stub_response_addrs(&response, id)
            .into_iter()
            .map(|addr| SocketAddr::new(addr, 0))
            .collect()
    }

    /// Splice after the peek gave up (observe-only modes): the bytes flow
    /// untouched and unjudged.
    pub(crate) fn splice_uninspected(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        workspace: IpAddr,
        dst: SocketAddr,
        peer: SocketAddr,
        prefix: Vec<u8>,
    ) {
        let dial_started = Instant::now();
        match self.fd.dial(workspace, dst, CONNECT_TIMEOUT) {
            Ok(upstream) => {
                self.observe_handshake(workspace, ProxyMode::Splice, dial_started.elapsed());
                let Some(_flow) = FlowGuard::register(
                    &self.flows,
                    &self.flow_ids,
                    workspace,
                    ProxyMode::Splice,
                    &client,
                    &upstream,
                ) else {
                    eprintln!("netd: flow registration failed for {workspace}; refusing splice");
                    return;
                };
                splice(
                    client,
                    upstream,
                    &self.shutdown,
                    &prefix,
                    policy.compiled.policy.tls.resolve_idle_timeout(),
                )
            }
            Err(error) => eprintln!("netd: blind splice to {dst} for {peer} failed: {error}"),
        }
    }

    pub(crate) fn splice(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        workspace: IpAddr,
        dst: SocketAddr,
        peer: SocketAddr,
        prefix: Vec<u8>,
    ) {
        let dial_started = Instant::now();
        match self.fd.dial(workspace, dst, CONNECT_TIMEOUT) {
            Ok(upstream) => {
                self.observe_handshake(workspace, ProxyMode::Splice, dial_started.elapsed());
                let Some(_flow) = FlowGuard::register(
                    &self.flows,
                    &self.flow_ids,
                    workspace,
                    ProxyMode::Splice,
                    &client,
                    &upstream,
                ) else {
                    eprintln!("netd: flow registration failed for {workspace}; refusing splice");
                    return;
                };
                splice(
                    client,
                    upstream,
                    &self.shutdown,
                    &prefix,
                    policy.compiled.policy.tls.resolve_idle_timeout(),
                )
            }
            Err(error) => {
                eprintln!("netd: upstream dial to {dst} for {peer} failed: {error}");
                self.bump(|stats| stats.upstream_errors += 1);
            }
        }
    }
}
