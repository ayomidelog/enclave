use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::{
    name_admitted, Decision, NormalizedView, Reason, Terminal, Tier, Verdict,
};
use enclave_netpolicy::name::normalize_name;
use enclave_netpolicy::peek::Peeked;
use enclave_netpolicy::policy::Mode;

use super::super::enforce::WorkspacePolicy;
use super::super::record::RecordVerdict;

use super::filter::splice;
use super::outcome::{answer_deny, cidr_allows, host_name, named_outcome};
use super::types::{DenyHow, FlowGuard, ProxyMode, Shared, T3Verdict};
/// An explicit request's destination: the host (name or IP literal,
/// brackets stripped) and port to resolve and dial. `connect` marks
/// CONNECT tunnels (head consumed, `200` then raw splice) versus
/// plain requests (whole request forwarded).
pub(crate) struct ExplicitTarget {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) connect: bool,
}

/// Parse an explicit request target. CONNECT takes authority-form
/// (`host:port`, port required); absolute-form takes `http(s)://`
/// URLs (default ports by scheme); origin-form (and `OPTIONS *`)
/// takes the destination from the Host header (default port 80). A
/// Host header disagreeing with an explicit authority is ambiguity,
/// not a fallback, so it rejects.
pub(crate) fn parse_explicit_target(
    method: &str,
    target: &str,
    host: Option<&str>,
) -> Option<ExplicitTarget> {
    if method.eq_ignore_ascii_case("CONNECT") {
        let (name, port) = split_host_port(target, None)?;
        if let Some(header) = host {
            let bare = host_name(header)?;
            if !bare.eq_ignore_ascii_case(&name) {
                return None;
            }
        }
        return Some(ExplicitTarget {
            host: name,
            port,
            connect: true,
        });
    }
    if let Some(scheme_end) = target.find("://") {
        let (scheme, rest) = target.split_at(scheme_end);
        let default = if scheme.eq_ignore_ascii_case("http") {
            80
        } else if scheme.eq_ignore_ascii_case("https") {
            443
        } else {
            return None;
        };
        let rest = &rest["://".len()..];
        let authority = match rest.find('/') {
            Some(index) => &rest[..index],
            None => rest,
        };
        let (name, port) = split_host_port(authority, Some(default))?;
        if let Some(header) = host {
            let bare = host_name(header)?;
            if !bare.eq_ignore_ascii_case(&name) {
                return None;
            }
        }
        return Some(ExplicitTarget {
            host: name,
            port,
            connect: false,
        });
    }
    if target == "*" || target.starts_with('/') {
        let header = host?;
        let bare = host_name(header)?;
        let (_, port) = split_host_port(header, Some(80))?;
        return Some(ExplicitTarget {
            host: bare,
            port,
            connect: false,
        });
    }
    None
}

/// Split `host[:port]`, brackets stripped. `default` fills a missing
/// port; `None` default requires one (CONNECT). Bare IPv6 without
/// brackets is ambiguous with `host:port`, so it rejects; bracketed
/// literals pass through for the IP-literal check downstream.
pub(crate) fn split_host_port(authority: &str, default: Option<u16>) -> Option<(String, u16)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (inner, port) = rest.split_once(']')?;
        if inner.is_empty() {
            return None;
        }
        if port.is_empty() {
            return Some((inner.to_string(), default?));
        }
        let digits = port.strip_prefix(':')?;
        return Some((inner.to_string(), parse_port(digits)?));
    }
    match authority.rsplit_once(':') {
        Some((host, digits)) => {
            if host.is_empty() || host.contains(':') {
                return None;
            }
            Some((host.to_string(), parse_port(digits)?))
        }
        None => Some((authority.to_string(), default?)),
    }
}

/// Offset just past the header terminator, mirroring the peek's
/// done rule (first `\r\n\r\n`). `None` only when the prefix never
/// held a complete head, which the peek guarantees against.
pub(crate) fn head_end(prefix: &[u8]) -> Option<usize> {
    prefix
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

pub(crate) fn parse_port(digits: &str) -> Option<u16> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port: u16 = digits.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

/// Explicit-mode policy denial: always the HTTP answer (403 or bare
/// close per `http`), since the client speaks HTTP by construction.
/// CONNECT denials label the tunnel target as the request.
pub(crate) fn explicit_deny_how(
    policy: &enclave_netpolicy::policy::Policy,
    method: &str,
    host: &str,
    target: &str,
) -> DenyHow {
    DenyHow::for_http(policy, method, host, target)
}

/// Answer a malformed explicit request: plain 400, no policy detail.
pub(crate) fn answer_bad_request(mut client: TcpStream, body: &str) {
    let response = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = client.write_all(response.as_bytes());
    let _ = client.shutdown(std::net::Shutdown::Both);
}

/// Answer an explicit request whose upstream is unreachable: 502, not
/// a policy verdict (the decision already allowed).
pub(crate) fn answer_bad_gateway(mut client: TcpStream) {
    let body = "Upstream unreachable\n";
    let response = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = client.write_all(response.as_bytes());
    let _ = client.shutdown(std::net::Shutdown::Both);
}

/// Timeout for one explicit-mode candidate dial. Shorter than the
/// transparent connect: several candidates may be tried in turn.
pub(crate) const EXPLICIT_DIAL_TIMEOUT: Duration = Duration::from_secs(3);

impl Shared {
    /// One direct-dialed connection (explicit mode): the request names
    /// its own destination (CONNECT authority, absolute-form URL, or
    /// origin-form Host). Names resolve through the enforcer
    /// in-process under the workspace's identity, so the real T2
    /// decides, collapses, and grants before the dial; the dial
    /// itself still faces T1. Denials answer 403 (policy) or 400
    /// (malformed);
    /// unreachable upstreams answer 502.
    pub(crate) fn serve_explicit(
        &self,
        client: TcpStream,
        policy: Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        peeked: Peeked,
        prefix: Vec<u8>,
    ) {
        let Peeked::Http(request) = &peeked else {
            // Direct TLS or unparseable bytes name no destination, in
            // every mode: refuse.
            self.emit(self.record(
                &policy,
                RecordVerdict::Deny,
                Reason::UnknownProtocol,
                None,
                None,
                None,
                None,
                None,
                workspace,
            ));
            self.bump(|stats| stats.proxy_denied += 1);
            return;
        };
        let soft = policy.compiled.policy.mode != Mode::Enforce;
        let Some(target) =
            parse_explicit_target(&request.method, &request.target, request.host.as_deref())
        else {
            self.emit(self.record(
                &policy,
                RecordVerdict::Deny,
                Reason::UnknownProtocol,
                None,
                None,
                None,
                Some(request.method.clone()),
                None,
                workspace,
            ));
            self.bump(|stats| stats.proxy_denied += 1);
            answer_bad_request(client, "Bad explicit proxy request\n");
            return;
        };
        // IP literals skip resolution; the dial faces T1 directly.
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            let dst = SocketAddr::new(ip, target.port);
            let cover = cidr_allows(&policy.compiled.policy, ip);
            let covered = cover.is_some() || policy.compiled.policy.tls.allow_no_sni;
            if !covered {
                self.emit(self.record(
                    &policy,
                    if soft {
                        RecordVerdict::WouldDeny
                    } else {
                        RecordVerdict::Deny
                    },
                    Reason::NoSni,
                    None,
                    None,
                    None,
                    Some(request.method.clone()),
                    Some(dst),
                    workspace,
                ));
                // Soft or not, a denied explicit target refuses: the
                // WouldDeny record above already observes the verdict,
                // and originating an upstream connection the policy
                // denies would create connectivity instead of watching
                // it. Only transparent splices preserve fate in soft
                // modes.
                self.bump(|stats| stats.proxy_denied += 1);
                answer_deny(
                    client,
                    explicit_deny_how(
                        &policy.compiled.policy,
                        &request.method,
                        &target.host,
                        &request.target,
                    ),
                    &policy,
                    None,
                    None,
                );
                return;
            }
            let (rule_id, layer) = cover.map_or((None, None), |(id, layer)| (Some(id), layer));
            self.emit(self.record(
                &policy,
                RecordVerdict::Allow,
                if rule_id.is_some() {
                    Reason::Rule
                } else {
                    Reason::NoSni
                },
                rule_id,
                layer,
                None,
                Some(request.method.clone()),
                Some(dst),
                workspace,
            ));
            self.bump(|stats| stats.proxied += 1);
            self.splice_explicit(
                client,
                &policy,
                peer,
                workspace,
                vec![dst],
                target.connect,
                prefix,
            );
            return;
        }
        let name = match normalize_name(&target.host) {
            Ok(name) => name,
            Err(_) => {
                self.emit(self.record(
                    &policy,
                    RecordVerdict::Deny,
                    Reason::UnknownProtocol,
                    None,
                    None,
                    None,
                    Some(request.method.clone()),
                    None,
                    workspace,
                ));
                self.bump(|stats| stats.proxy_denied += 1);
                answer_bad_request(client, "Bad explicit proxy request\n");
                return;
            }
        };
        // The name gate pre-checks quickly with correct attribution;
        // the stub resolution below is authoritative (T2 may still
        // refuse via collapse, CNAME scan, or rebinding).
        let admitted = name_admitted(&policy.compiled.policy, &name, &*self.snapshots);
        if admitted.is_none() {
            let outcome = named_outcome(
                soft,
                Decision {
                    verdict: Verdict::Deny,
                    reason: Reason::Default,
                    tier: Tier::T3,
                    path: Vec::new(),
                    terminal: Terminal {
                        rule_id: "default".to_string(),
                        layer: None,
                    },
                    notes: Vec::new(),
                    normalized: NormalizedView {
                        host: Some(name.as_str().to_string()),
                        path: None,
                    },
                },
                Some(target.host.clone()),
                Some(request.method.clone()),
                explicit_deny_how(
                    &policy.compiled.policy,
                    &request.method,
                    &target.host,
                    &request.target,
                ),
            );
            self.emit(self.record(
                &policy,
                outcome.record,
                outcome.reason,
                outcome.rule_id.clone(),
                outcome.layer,
                outcome.name,
                outcome.method,
                None,
                workspace,
            ));
            match outcome.verdict {
                T3Verdict::Splice => {
                    // The gate denied but soft mode splices: still
                    // refuse rather than originating an upstream
                    // connection the policy denies (see above).
                    self.bump(|stats| stats.proxy_denied += 1);
                    answer_deny(
                        client,
                        explicit_deny_how(
                            &policy.compiled.policy,
                            &request.method,
                            &target.host,
                            &request.target,
                        ),
                        &policy,
                        Some("default"),
                        None,
                    );
                }
                T3Verdict::Deny(how) => {
                    self.bump(|stats| stats.proxy_denied += 1);
                    answer_deny(
                        client,
                        how,
                        &policy,
                        outcome.rule_id.as_deref(),
                        outcome.layer,
                    );
                }
            }
            return;
        }
        let (rule_id, layer) = admitted.expect("name admitted above");
        let reason = if rule_id == "default" {
            Reason::Default
        } else if rule_id.starts_with("list:") {
            Reason::List
        } else {
            Reason::Rule
        };
        let addrs = self.stub_resolve(&policy, workspace, &name, target.port);
        if addrs.is_empty() {
            // T2 refused (collapse, CNAME deny, rebinding): its own
            // record carries the true reason; here, fall through.
            self.emit(self.record(
                &policy,
                RecordVerdict::Deny,
                Reason::Default,
                Some("default".to_string()),
                None,
                Some(target.host.clone()),
                Some(request.method.clone()),
                None,
                workspace,
            ));
            self.bump(|stats| stats.proxy_denied += 1);
            answer_deny(
                client,
                explicit_deny_how(
                    &policy.compiled.policy,
                    &request.method,
                    &target.host,
                    &request.target,
                ),
                &policy,
                Some("default"),
                None,
            );
            return;
        }
        self.emit(self.record(
            &policy,
            RecordVerdict::Allow,
            reason,
            Some(rule_id),
            layer,
            Some(target.host.clone()),
            Some(request.method.clone()),
            Some(addrs[0]),
            workspace,
        ));
        self.bump(|stats| stats.proxied += 1);
        self.splice_explicit(
            client,
            &policy,
            peer,
            workspace,
            addrs,
            target.connect,
            prefix,
        );
    }

    /// Dial the first reachable candidate and splice. CONNECT consumes
    /// its head (the tunnel starts after `200`); plain requests flow
    /// whole, prefix first. All candidates failing answers 502.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn splice_explicit(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        addrs: Vec<SocketAddr>,
        connect: bool,
        prefix: Vec<u8>,
    ) {
        for dst in &addrs {
            let dial_started = Instant::now();
            match self.fd.dial(workspace, *dst, EXPLICIT_DIAL_TIMEOUT) {
                Ok(upstream) => {
                    self.observe_handshake(workspace, ProxyMode::Splice, dial_started.elapsed());
                    let _flow = FlowGuard::register(
                        &self.flows,
                        &self.flow_ids,
                        workspace,
                        ProxyMode::Splice,
                        &client,
                        &upstream,
                    );
                    let idle = policy.compiled.policy.tls.resolve_idle_timeout();
                    if connect {
                        let mut client = client;
                        if client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .is_err()
                        {
                            return;
                        }
                        // Bytes pipelined with the head belong to the
                        // tunnel; the peek guarantees the terminator.
                        let tail = head_end(&prefix).map_or(&[][..], |end| &prefix[end..]);
                        splice(client, upstream, &self.shutdown, tail, idle);
                    } else {
                        splice(client, upstream, &self.shutdown, &prefix, idle);
                    }
                    return;
                }
                Err(_) => continue,
            }
        }
        eprintln!("netd: explicit dial to {peer} failed for all candidates");
        self.bump(|stats| stats.upstream_errors += 1);
        answer_bad_gateway(client);
    }
}
