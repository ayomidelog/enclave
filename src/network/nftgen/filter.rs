use super::*;

pub(crate) fn render_filter(
    script: &mut String,
    footprints: &[RuleFootprint],
    list_sets: usize,
    input: &GenInput<'_>,
) {
    let policy = input.policy;
    let enforcing = policy.mode == Mode::Enforce;
    let chain_policy = match (enforcing, policy.effective_default()) {
        (true, DefaultAction::Deny) => "drop",
        _ => "accept",
    };
    script.push_str(&format!(
        "\tchain out {{\n\t\ttype filter hook output priority 0; policy {chain_policy};\n\t\tjump {EGRESS_CHAIN}\n\t}}\n"
    ));
    script.push_str(&format!("\tchain {EGRESS_CHAIN} {{\n"));
    script.push_str(&format!(
        "\t\toifname \"lo\" counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tct state established,related counter accept comment \"{ALLOW_TAG}\"\n"
    ));
    if !input.ipv6_egress {
        script.push_str(&format!(
            "\t\tmeta nfproto ipv6 counter drop comment \"{DENY_TAG}\"\n"
        ));
    } else {
        // ICMPv6 errors and neighbor discovery keep v6 working; echo and
        // the rest stay under policy control. v6 DNS drops: the v4
        // dnat cannot catch this family and there is no v6 resolver
        // address, so direct v6 DNS would bypass T2 — fail closed
        // instead (AAAA answers arrive over the v4 transport).
        script.push_str(&format!(
            "\t\ticmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect }} counter accept comment \"{ALLOW_TAG}\"\n"
        ));
        script.push_str(&format!(
            "\t\tmeta nfproto ipv6 udp dport 53 counter drop comment \"{DENY_TAG}\"\n\
             \t\tmeta nfproto ipv6 tcp dport 53 counter drop comment \"{DENY_TAG}\"\n"
        ));
    }
    // Tiny non-first fragments: local stacks never emit them, and overlap
    // games hide headers from the matches below. (IPv6 output is either
    // dropped wholesale above or trusted to the stack's reassembly.)
    script.push_str(&format!(
        "\t\tip frag-off & 0x1fff != 0 ip length < 68 counter drop comment \"{DENY_TAG}\"\n"
    ));
    script.push_str(&format!(
        "\t\tct state invalid counter drop comment \"{DENY_TAG}\"\n"
    ));
    // The T3 redirect rewrites daddr to 127.0.0.1 while oif stays the
    // egress interface (proven live: `oif \"eth0\" ... daddr 127.0.0.1`),
    // so redirected SYNs match neither the loopback accept above nor any
    // allow below, and the static loopback block would drop them. Accept
    // the rewritten port explicitly, before the static blocks. Direct
    // connects to the proxy port stay policy-gated: the proxy enforces
    // T3 itself and its upstream dial still faces T1.
    if t3_active(policy) {
        let proxy = crate::network::ipam::NETD_PROXY_PORT;
        script.push_str(&format!(
            "\t\tip daddr 127.0.0.1 tcp dport {proxy} counter accept comment \"{ALLOW_TAG}\"\n"
        ));
    }
    // An operator-owned sinkhole stays reachable on web ports so its
    // block page loads, ahead of the static blocks (it may name
    // loopback or LAN space the blocks otherwise deny).
    if policy.dns.on_deny == enclave_netpolicy::policy::OnDeny::Sinkhole {
        match policy.dns.sinkhole_address {
            Some(std::net::IpAddr::V4(_)) => {
                script.push_str(&format!(
                    "\t\tip daddr @sinkhole_v4 tcp dport {{ 80, 443 }} counter accept comment \"{ALLOW_TAG}\"\n"
                ));
            }
            Some(std::net::IpAddr::V6(_)) => {
                script.push_str(&format!(
                    "\t\tip6 daddr @sinkhole_v6 tcp dport {{ 80, 443 }} counter accept comment \"{ALLOW_TAG}\"\n"
                ));
            }
            None => {}
        }
    }
    script.push_str(&format!(
        "\t\tip daddr @static_deny_v4 counter drop comment \"{DENY_TAG}\"\n\
         \t\tip6 daddr @static_deny_v6 counter drop comment \"{DENY_TAG}\"\n"
    ));
    // The redirected resolver traffic: after DNAT every port-53 packet
    // aims at `netd`, and it must be accepted before the default verdict.
    script.push_str(&format!(
        "\t\tip daddr {} udp dport 53 counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tip daddr {} tcp dport 53 counter accept comment \"{ALLOW_TAG}\"\n",
        input.netd_ip, input.netd_ip,
    ));
    // Redirected proxy traffic is accepted above, next to the static
    // blocks it must precede (see the T3 note there).
    if enforcing {
        // Denies first (unchanged order), then port-naming allows: only
        // a rule that names the port wins over the protocol drops.
        for footprint in footprints
            .iter()
            .filter(|footprint| footprint.action == Action::Deny)
        {
            render_footprint(script, footprint);
        }
        for footprint in footprints
            .iter()
            .filter(|footprint| footprint.action == Action::Allow && footprint.names_ports)
        {
            render_footprint(script, footprint);
        }
        // Protocol drops sit after port-naming allows but before
        // portless ones: a portless allow never mentioned DoT/QUIC/DoH,
        // so it must not preempt their handling. Default accepts sort
        // below for the same reason (insertion status must not change
        // DoT/QUIC/DoH treatment).
        script.push_str(&format!(
            "\t\ttcp dport 853 counter drop comment \"{DENY_TAG}\"\n"
        ));
        if policy.quic.mode == QuicMode::Block {
            script.push_str(&format!(
                "\t\tudp dport 443 counter drop comment \"{DENY_TAG}\"\n"
            ));
        }
        script.push_str(&format!(
            "\t\tip daddr @doh_v4 tcp dport 443 counter drop comment \"{DENY_TAG}\"\n\
             \t\tip6 daddr @doh_v6 tcp dport 443 counter drop comment \"{DENY_TAG}\"\n"
        ));
        for footprint in footprints
            .iter()
            .filter(|footprint| footprint.action == Action::Allow && !footprint.names_ports)
        {
            render_footprint(script, footprint);
        }
        // Allow-list admissions sort with the portless allows: lists
        // name no ports, so protocol drops keep precedence over them.
        for index in 0..list_sets {
            let (set_v4, set_v6) = list_insertion_sets(index);
            script.push_str(&format!(
                "\t\tip daddr @{set_v4} counter accept comment \"{ALLOW_TAG}\"\n\
                 \t\tip6 daddr @{set_v6} counter accept comment \"{ALLOW_TAG}\"\n"
            ));
        }
        if policy.effective_default() == DefaultAction::Allow {
            let (shared_v4, shared_v6) = insertion_sets(None);
            script.push_str(&format!(
                "\t\tip daddr @{shared_v4} counter accept comment \"{ALLOW_TAG}\"\n\
                 \t\tip6 daddr @{shared_v6} counter accept comment \"{ALLOW_TAG}\"\n"
            ));
        }
    }
    match (enforcing, policy.effective_default()) {
        (true, DefaultAction::Deny) => {
            if policy.response.tcp == enclave_netpolicy::policy::TcpResponse::Reset {
                script.push_str(&format!(
                    "\t\tmeta l4proto tcp counter reject with tcp reset comment \"{DENY_TAG}\"\n"
                ));
            }
            script.push_str(&format!("\t\tcounter drop comment \"{DENY_TAG}\"\n"));
        }
        _ => {
            script.push_str(&format!("\t\tcounter accept comment \"{ALLOW_TAG}\"\n"));
        }
    }
    script.push_str("\t}\n");
    // The only legitimate door into the namespace is the daemon's
    // published-port proxy, which enters over loopback after evaluating
    // the workspace ingress section; direct arrivals (host included)
    // drop. Monitor and learn stay observation-only and skip the chain.
    if enforcing {
        render_input(script, input);
    }
}

/// Input chain: loopback and replies pass, everything else drops counted.
/// With v6 egress, neighbor discovery and router advertisements pass too,
/// or SLAAC breaks under the drop.
fn render_input(script: &mut String, input: &GenInput<'_>) {
    script.push_str(&format!(
        "\tchain in {{\n\t\ttype filter hook input priority 0; policy drop;\n\
         \t\tiifname \"lo\" counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tct state established,related counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tct state invalid counter drop comment \"{DENY_TAG}\"\n"
    ));
    if input.ipv6_egress {
        script.push_str(&format!(
            "\t\ticmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect }} counter accept comment \"{ALLOW_TAG}\"\n"
        ));
    }
    script.push_str(&format!("\t\tcounter drop comment \"{DENY_TAG}\"\n\t}}\n"));
}

/// One rule's verdict lines: its dynamic sets and static sets under each
/// transport it carries. v4 and v6 render together so a domain's two
/// families admit atomically.
fn render_footprint(script: &mut String, footprint: &RuleFootprint) {
    let (verdict, tag) = match footprint.action {
        Action::Allow => ("accept", ALLOW_TAG),
        Action::Deny => ("drop", DENY_TAG),
    };
    let mut matches = Vec::new();
    if let Some(index) = footprint.dynamic {
        matches.push(format!("ip daddr @{}", dynamic_set("v4", index)));
        matches.push(format!("ip6 daddr @{}", dynamic_set("v6", index)));
    }
    for family in ["v4", "v6"] {
        let cidrs = if family == "v4" {
            &footprint.static_v4
        } else {
            &footprint.static_v6
        };
        if cidrs.is_empty() {
            continue;
        }
        let addr = if family == "v4" { "ip" } else { "ip6" };
        matches.push(format!(
            "{addr} daddr @{}",
            static_set(footprint.action, family, footprint.index)
        ));
    }
    for addr_match in &matches {
        for transport in &footprint.transports {
            script.push_str(&format!(
                "\t\t{addr_match}{} counter {verdict} comment \"{tag}\"\n",
                padded(transport)
            ));
        }
    }
}

fn padded(fragment: &str) -> String {
    if fragment.is_empty() {
        String::new()
    } else {
        format!(" {fragment}")
    }
}
