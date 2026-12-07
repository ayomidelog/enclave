use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::{
    decide, name_admitted, Decision, ListMatcher, NormalizedView, Reason, RequestCtx, Terminal,
    Tier, Verdict,
};
use enclave_netpolicy::name::{normalize_name, NormalizedName};
use enclave_netpolicy::peek::{self, PeekResult, Peeked};
use enclave_netpolicy::policy::{Layer, Mode};
use enclave_netpolicy::rule::{Action, Protocol};

use super::super::enforce::WorkspacePolicy;
use super::super::record::RecordVerdict;

use super::types::{DenyHow, T3Outcome, T3Verdict};
/// Read until the peek decides, the deadline passes, or the client goes
/// away. Returns the verdict plus the consumed prefix, which the splice
/// flushes upstream first (it is already off the client socket). `Err`
/// carries the partial prefix for the same reason; it is only the
/// deadline/client failure, never a peek verdict: malformed and unknown
/// inputs are decisions, not errors.
pub(crate) fn peek_client(
    mut client: &TcpStream,
    peer: SocketAddr,
) -> Result<(Peeked, Vec<u8>), Vec<u8>> {
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    let mut buffered = Vec::new();
    let mut chunk = vec![0u8; 4096];
    loop {
        match peek::peek(&buffered) {
            PeekResult::Done(peeked) => return Ok((peeked, buffered)),
            PeekResult::NeedMore(want) => {
                let now = Instant::now();
                if now >= deadline {
                    eprintln!("netd: handshake deadline for {peer}");
                    return Err(buffered);
                }
                // Bound the buffer by the largest verdict the peek can
                // still reach; past both caps the peek itself refuses.
                let cap = peek::MAX_TLS_RECORD.max(peek::MAX_HTTP_HEADERS);
                if buffered.len() >= cap {
                    return Ok((Peeked::Invalid(peek::PeekInvalid::HeadersTooLong), buffered));
                }
                if client.set_read_timeout(Some(deadline - now)).is_err() {
                    return Err(buffered);
                }
                let need = want.saturating_sub(buffered.len()).clamp(1, chunk.len());
                match client.read(&mut chunk[..need]) {
                    Ok(0) => return Err(buffered),
                    Ok(n) => buffered.extend_from_slice(&chunk[..n]),
                    Err(_) => return Err(buffered),
                }
            }
        }
    }
}

/// Decide one peeked connection: splice it or answer the denial. Pure
/// over the policy plus the peek, so the adversarial suite pins it
/// without sockets.
pub(crate) fn decide_connection(
    policy: &enclave_netpolicy::policy::Policy,
    host_local_allowed: bool,
    peeked: &Peeked,
    dst: &SocketAddr,
    lists: &dyn ListMatcher,
) -> T3Outcome {
    let soft = policy.mode != Mode::Enforce;
    match peeked {
        Peeked::Tls(hello) => {
            if hello.has_ech && policy.tls.ech == enclave_netpolicy::policy::EchMode::Block {
                return deny_outcome(
                    soft,
                    Reason::EchBlocked,
                    None,
                    None,
                    hello.sni.clone(),
                    None,
                    DenyHow::for_tls(policy),
                );
            }
            match hello.sni.as_deref() {
                None => no_sni_outcome(policy, soft, dst, true),
                Some(sni) => match normalize_name(sni) {
                    Err(_) => no_sni_outcome(policy, soft, dst, true),
                    Ok(name) => {
                        let decision = decide(
                            policy,
                            &RequestCtx {
                                tier: Tier::T3,
                                protocol: Some(Protocol::Tcp),
                                dst_ip: Some(dst.ip()),
                                dst_port: Some(dst.port()),
                                name: Some(name.clone()),
                                url: None,
                                method: None,
                                host_local_allowed,
                            },
                            lists,
                        );
                        apply_name_gate(
                            soft,
                            policy,
                            decision,
                            &name,
                            sni.to_string(),
                            None,
                            DenyHow::for_tls(policy),
                            lists,
                        )
                    }
                },
            }
        }
        Peeked::Http(request) if request.method.eq_ignore_ascii_case("CONNECT") => {
            // CONNECT to the transparent listener is rejected: tunnels
            // are an explicit-mode request (direct dial), never a
            // REDIRECTed one. Handled exactly like unknown bytes.
            unknown_outcome(policy, soft, Some(request.method.clone()))
        }
        Peeked::Http(request) => match request.host.as_deref() {
            None => no_sni_outcome(policy, soft, dst, false),
            Some(host) => match host_name(host) {
                None => no_sni_outcome(policy, soft, dst, false),
                Some(bare) => match normalize_name(&bare) {
                    Err(_) => no_sni_outcome(policy, soft, dst, false),
                    Ok(name) => {
                        let decision = decide(
                            policy,
                            &RequestCtx {
                                tier: Tier::T3,
                                protocol: Some(Protocol::Tcp),
                                dst_ip: Some(dst.ip()),
                                dst_port: Some(dst.port()),
                                name: Some(name.clone()),
                                url: None,
                                method: None,
                                host_local_allowed,
                            },
                            lists,
                        );
                        apply_name_gate(
                            soft,
                            policy,
                            decision,
                            &name,
                            host.to_string(),
                            Some(request.method.clone()),
                            DenyHow::for_http(policy, &request.method, host, &request.target),
                            lists,
                        )
                    }
                },
            },
        },
        Peeked::Unknown => unknown_outcome(policy, soft, None),
        Peeked::Invalid(_) => {
            if soft {
                T3Outcome {
                    verdict: T3Verdict::Splice,
                    record: RecordVerdict::WouldDeny,
                    reason: Reason::UnknownProtocol,
                    rule_id: None,
                    layer: None,
                    name: None,
                    method: None,
                }
            } else {
                T3Outcome {
                    verdict: T3Verdict::Deny(DenyHow::Close),
                    record: RecordVerdict::Deny,
                    reason: Reason::UnknownProtocol,
                    rule_id: None,
                    layer: None,
                    name: None,
                    method: None,
                }
            }
        }
    }
}

/// A named verdict through the T3 name gate. `decide` covers the IP
/// side (deny CIDRs, ceilings, ports); then `name_admitted` covers the
/// SNI/Host itself, which OR'd matchers would otherwise let ride any
/// admitted address. A `decide` deny keeps its attribution; an allow
/// re-resolves to the admitting name rule (`"default"` when the name
/// fell through), so the record names what admitted the SNI.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_name_gate(
    soft: bool,
    policy: &enclave_netpolicy::policy::Policy,
    decision: Decision,
    name: &NormalizedName,
    raw: String,
    method: Option<String>,
    deny: DenyHow,
    lists: &dyn ListMatcher,
) -> T3Outcome {
    if decision.verdict == Verdict::Deny {
        return named_outcome(soft, decision, Some(raw), method, deny);
    }
    let gated = match name_admitted(policy, name, lists) {
        Some((rule_id, layer)) => {
            let reason = if rule_id == "default" {
                Reason::Default
            } else if rule_id.starts_with("list:") {
                Reason::List
            } else {
                Reason::Rule
            };
            Decision {
                verdict: Verdict::Allow,
                reason,
                tier: Tier::T3,
                path: Vec::new(),
                terminal: Terminal { rule_id, layer },
                notes: Vec::new(),
                normalized: NormalizedView {
                    host: Some(name.as_str().to_string()),
                    path: None,
                },
            }
        }
        None => Decision {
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
    };
    named_outcome(soft, gated, Some(raw), method, deny)
}

/// Unknown bytes (and transparent CONNECT, which is rejected the
/// same way): splice only when allowed or soft, else reset.
pub(crate) fn unknown_outcome(
    policy: &enclave_netpolicy::policy::Policy,
    soft: bool,
    method: Option<String>,
) -> T3Outcome {
    let allow = policy.tls.resolve_unknown(policy.effective_default())
        == enclave_netpolicy::policy::UnknownProtocol::Allow;
    if allow || soft {
        T3Outcome {
            verdict: T3Verdict::Splice,
            record: soft_record(soft),
            reason: Reason::UnknownProtocol,
            rule_id: None,
            layer: None,
            name: None,
            method,
        }
    } else {
        T3Outcome {
            verdict: T3Verdict::Deny(DenyHow::Reset),
            record: RecordVerdict::Deny,
            reason: Reason::UnknownProtocol,
            rule_id: None,
            layer: None,
            name: None,
            method,
        }
    }
}

/// A named verdict: allow splices; deny answers per mode.
pub(crate) fn named_outcome(
    soft: bool,
    decision: Decision,
    name: Option<String>,
    method: Option<String>,
    deny: DenyHow,
) -> T3Outcome {
    if decision.verdict == Verdict::Allow {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: RecordVerdict::Allow,
            reason: decision.reason,
            rule_id: Some(decision.terminal.rule_id),
            layer: decision.terminal.layer,
            name,
            method,
        };
    }
    if soft {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: RecordVerdict::WouldDeny,
            reason: decision.reason,
            rule_id: Some(decision.terminal.rule_id),
            layer: decision.terminal.layer,
            name,
            method,
        };
    }
    T3Outcome {
        verdict: T3Verdict::Deny(deny),
        record: RecordVerdict::Deny,
        reason: decision.reason,
        rule_id: Some(decision.terminal.rule_id),
        layer: decision.terminal.layer,
        name,
        method,
    }
}

/// No usable SNI/Host: splice only when the destination is CIDR-authorized
/// or the policy allows it; otherwise deny with `no_sni`.
pub(crate) fn no_sni_outcome(
    policy: &enclave_netpolicy::policy::Policy,
    soft: bool,
    dst: &SocketAddr,
    tls: bool,
) -> T3Outcome {
    if policy.tls.allow_no_sni {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: soft_record(soft),
            reason: Reason::NoSni,
            rule_id: None,
            layer: None,
            name: None,
            method: None,
        };
    }
    if let Some((rule_id, layer)) = cidr_allows(policy, dst.ip()) {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: soft_record(soft),
            reason: Reason::Rule,
            rule_id: Some(rule_id),
            layer,
            name: None,
            method: None,
        };
    }
    if soft {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: RecordVerdict::WouldDeny,
            reason: Reason::NoSni,
            rule_id: None,
            layer: None,
            name: None,
            method: None,
        };
    }
    T3Outcome {
        verdict: T3Verdict::Deny(if tls {
            DenyHow::for_tls(policy)
        } else {
            DenyHow::Close
        }),
        record: RecordVerdict::Deny,
        reason: Reason::NoSni,
        rule_id: None,
        layer: None,
        name: None,
        method: None,
    }
}

/// A splice that a soft mode allowed despite the verdict records
/// `would_deny`; hard allows record `allow`.
pub(crate) fn soft_record(soft: bool) -> RecordVerdict {
    if soft {
        RecordVerdict::WouldDeny
    } else {
        RecordVerdict::Allow
    }
}

/// A policy deny with attribution, for ECH and other pre-decision denies.
#[allow(clippy::too_many_arguments)]
pub(crate) fn deny_outcome(
    soft: bool,
    reason: Reason,
    rule_id: Option<String>,
    layer: Option<Layer>,
    name: Option<String>,
    method: Option<String>,
    deny: DenyHow,
) -> T3Outcome {
    if soft {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: RecordVerdict::WouldDeny,
            reason,
            rule_id,
            layer,
            name,
            method,
        };
    }
    T3Outcome {
        verdict: T3Verdict::Deny(deny),
        record: RecordVerdict::Deny,
        reason,
        rule_id,
        layer,
        name,
        method,
    }
}

/// Strip a Host header value to a bare name: drop userinfo, brackets,
/// port, and one trailing dot. Empty or unparseable hosts refuse.
pub(crate) fn host_name(host: &str) -> Option<String> {
    let without_userinfo = host.split('@').next_back()?;
    let bare = if let Some(inner) = without_userinfo
        .strip_prefix('[')
        .and_then(|rest| rest.split(']').next())
    {
        inner
    } else {
        without_userinfo.split(':').next()?
    };
    let bare = bare.strip_suffix('.').unwrap_or(bare);
    if bare.is_empty() {
        return None;
    }
    Some(bare.to_string())
}

/// Whether a CIDR-only allow rule covers `ip`: the "destination in
/// static_allow" half of the no-SNI rule. Rules naming domains cannot
/// except (nameless access to a named resource needs its name), and
/// URL-bearing rules cannot except (their conditions are unevaluated
/// below T4), mirroring the rebinding exception. Returns the first
/// covering rule for attribution.
pub(crate) fn cidr_allows(
    policy: &enclave_netpolicy::policy::Policy,
    ip: IpAddr,
) -> Option<(String, Option<Layer>)> {
    for layer in [
        Layer::System,
        Layer::Project,
        Layer::Template,
        Layer::Workspace,
    ] {
        let Some(layer_policy) = policy.layers.get(&layer) else {
            continue;
        };
        for rule in &layer_policy.rules {
            if rule.action != Action::Allow || !rule.urls.is_empty() || !rule.domains.is_empty() {
                continue;
            }
            if rule.cidrs.iter().any(|cidr| cidr.contains(ip)) {
                return Some((rule.id.clone(), Some(layer)));
            }
        }
    }
    None
}

/// Answer one denial on the client connection. The 403 attribution is
/// filled by the caller after the decision returns it.
pub(crate) fn answer_deny(
    mut client: TcpStream,
    how: DenyHow,
    policy: &WorkspacePolicy,
    rule_id: Option<&str>,
    layer: Option<Layer>,
) {
    match how {
        DenyHow::Close => {
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
        DenyHow::Reset => {
            set_linger_zero(&client);
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
        DenyHow::TlsAlert => {
            let _ = client.write_all(&TLS_ALERT_ACCESS_DENIED);
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
        DenyHow::Http403 { request } => {
            let response = render_http403(
                &policy.compiled.policy,
                rule_id,
                layer,
                &policy.workspace_name,
                &request,
            );
            let _ = client.write_all(&response);
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The 403 block page, shared by the TCP answer path and the filter
/// pump (whose legs may be TLS sessions, not sockets). The workspace
/// prints by name: an address means nothing to the operator holding
/// this page, and the explain hint takes the name.
pub(crate) fn render_http403(
    policy: &enclave_netpolicy::policy::Policy,
    rule_id: Option<&str>,
    layer: Option<Layer>,
    workspace: &str,
    request: &str,
) -> Vec<u8> {
    let mut body = String::from("Blocked by Enclave network policy\n");
    if policy.tls.reveal_rule {
        if let Some(rule) = rule_id {
            let layer = layer
                .map(|layer| format!("{layer:?}").to_lowercase() + " layer")
                .unwrap_or_else(|| "policy".to_string());
            body.push_str(&format!("rule: {rule} ({layer})\n"));
        }
    }
    body.push_str(&format!("request: {request}\n"));
    if !workspace.is_empty() {
        body.push_str(&format!(
            "explain: enclave network explain {workspace} {request}\n"
        ));
    }
    format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

pub(crate) fn set_linger_zero(stream: &TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

/// total budget to complete the peek, drips included.
pub(crate) const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);

/// TLS `fatal access_denied` alert, sent when the policy answers denied
/// handshakes with an alert instead of a bare close.
pub(crate) const TLS_ALERT_ACCESS_DENIED: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31];
