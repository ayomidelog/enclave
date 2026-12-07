use super::*;

/// Whether the policy wants T3 interception: `sni` level or above, in
/// any mode (observe-only modes redirect to watch, not to block).
pub(crate) fn t3_active(policy: &Policy) -> bool {
    policy.enforcement >= EnforcementLevel::Sni
}

/// Whether L7 steering must also cover statically-allowed CIDRs: any
/// live rule with URL matchers needs its hosts' traffic judged past
/// T1, and a direct-IP dial into a statically-allowed CIDR carries no
/// DNS pin to steer it. Without this the proxy never sees those flows
/// and URL rules go unenforced for IP dials (the static accept relays
/// them direct). Scoped to URL-bearing policies only: plain CIDR
/// allows keep flowing direct, so an owned sinkhole still refuses
/// fast, unredirected, and non-URL phases pay no proxying cost.
fn needs_l7_static_steering(policy: &Policy) -> bool {
    ordered_rules(policy)
        .iter()
        .any(|rule| !rule.urls.is_empty())
}

/// The proxied TCP ports: 80, 443, and configured extras, deduped.
fn t3_ports(policy: &Policy) -> Vec<u16> {
    let mut ports = vec![80, 443];
    ports.extend(policy.tls.tls_ports.iter().copied());
    ports.sort_unstable();
    ports.dedup();
    ports
}

pub(crate) fn render_dstnat(
    script: &mut String,
    footprints: &[RuleFootprint],
    list_sets: usize,
    input: &GenInput<'_>,
) {
    script.push_str(&format!(
        "\tchain {DSTNAT_CHAIN} {{\n\t\ttype nat hook output priority dstnat;\n\
         \t\tudp dport 53 counter dnat ip to {}:53 comment \"enclave-dns\"\n\
         \t\ttcp dport 53 counter dnat ip to {}:53 comment \"enclave-dns\"\n",
        input.netd_ip, input.netd_ip,
    ));
    // T3 stays T1's junior: under default-deny only traffic already
    // admitted to an allow rule's dynamic set redirects (deny rules keep
    // the final word on the proxied upstream leg, which netd dials from
    // this namespace). Default-allow and observe-only modes redirect
    // everything, to enforce or to watch. IPv4 only: without bridge v6
    // there is no v6 proxy address, so v6 stays T1/T2-only.
    //
    // REDIRECT, not DNAT: the listener lives in this netns (conntrack is
    // per-netns, so a cross-namespace DNAT would blind SO_ORIGINAL_DST).
    // The rewrite sets daddr to 127.0.0.1 while oif stays the egress
    // device, so the filter accepts the rewritten port explicitly (see
    // the T3 note there). The mark exclusion keeps netd's own upstream
    // dials (marked, same namespace) from looping back in.
    if t3_active(input.policy) {
        let ports = t3_ports(input.policy)
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let proxy = crate::network::ipam::NETD_PROXY_PORT;
        let mark = crate::network::ipam::NETD_UPSTREAM_MARK;
        let gated = input.policy.mode == Mode::Enforce
            && input.policy.effective_default() == DefaultAction::Deny;
        if gated {
            for footprint in footprints {
                if footprint.action != Action::Allow {
                    continue;
                }
                let Some(index) = footprint.dynamic else {
                    continue;
                };
                script.push_str(&format!(
                    "\t\ttcp dport {{ {ports} }} ip daddr @{} meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
                    dynamic_set("v4", index),
                ));
            }
            // L7 static steering (see needs_l7_static_steering): precise
            // dynamic pins first, then the broader static catch for
            // URL-bearing policies. Same proxy either way, so order only
            // shapes counters. Deny statics stay unredirected: denied
            // traffic drops at T1 and must never reach the proxy.
            if needs_l7_static_steering(input.policy) {
                for footprint in footprints {
                    if footprint.action != Action::Allow || footprint.static_v4.is_empty() {
                        continue;
                    }
                    script.push_str(&format!(
                        "\t\ttcp dport {{ {ports} }} ip daddr @{} meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
                        static_set(Action::Allow, "v4", footprint.index),
                    ));
                }
            }
            for index in 0..list_sets {
                let (set_v4, _) = list_insertion_sets(index);
                script.push_str(&format!(
                    "\t\ttcp dport {{ {ports} }} ip daddr @{set_v4} meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
                ));
            }
        } else {
            // v4 only, like the gated pins above: the proxy listens
            // v4, so a family-blind redirect would shunt v6 into a
            // listener that cannot take it. v6 stays T1/T2-only.
            script.push_str(&format!(
                "\t\ttcp dport {{ {ports} }} meta nfproto ipv4 meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
            ));
        }
        // The default sinkhole is proxy-served: redirect it ungated so
        // denied names land on the deny path's block page. An explicit
        // sinkhole is owner-served instead (statically allowed below),
        // never redirected.
        if input.policy.dns.on_deny == enclave_netpolicy::policy::OnDeny::Sinkhole
            && input.policy.dns.sinkhole_address.is_none()
        {
            let sink = enclave_netpolicy::policy::DEFAULT_SINKHOLE_V4;
            script.push_str(&format!(
                "\t\ttcp dport {{ {ports} }} ip daddr {sink} meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
            ));
        }
    }
    script.push_str("\t}\n");
}
