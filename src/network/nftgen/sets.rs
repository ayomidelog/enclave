use super::*;

pub(crate) fn static_set(action: Action, family: &str, index: usize) -> String {
    let side = match action {
        Action::Allow => "allow",
        Action::Deny => "deny",
    };
    format!("static_{side}_{family}_{index}")
}

pub(crate) fn render_sets(
    script: &mut String,
    footprints: &[RuleFootprint],
    list_sets: usize,
    input: &GenInput<'_>,
) {
    // Monitor and learn observe without enforcing: no per-rule verdicts,
    // so no per-rule sets (`netd` skips insertion to match). The
    // hardcoded and DoH sets stay as the stable skeleton.
    let footprints: &[RuleFootprint] = if input.policy.mode == Mode::Enforce {
        footprints
    } else {
        &[]
    };
    let list_sets = if input.policy.mode == Mode::Enforce {
        list_sets
    } else {
        0
    };
    for footprint in footprints {
        if footprint.dynamic.is_some() {
            for family in ["v4", "v6"] {
                script.push_str(&format!(
                    "\tset {} {{\n\t\ttype {};\n\t\tflags timeout;\n\t\tsize {DYNAMIC_SET_SIZE};\n\t}}\n",
                    dynamic_set(family, footprint.index),
                    if family == "v4" { "ipv4_addr" } else { "ipv6_addr" },
                ));
            }
        }
        for (family, cidrs) in [("v4", &footprint.static_v4), ("v6", &footprint.static_v6)] {
            if cidrs.is_empty() {
                continue;
            }
            let addr = if family == "v4" {
                "ipv4_addr"
            } else {
                "ipv6_addr"
            };
            script.push_str(&format!(
                "\tset {} {{\n\t\ttype {addr};\n\t\tflags interval;\n\t\telements = {{ {} }};\n\t}}\n",
                static_set(footprint.action, family, footprint.index),
                cidrs.join(", "),
            ));
        }
    }
    // Per-allow-list dynamic sets, indexed like rule sets: list
    // admissions land attributed per reference. Deny lists admit
    // nothing and define no sets.
    for index in 0..list_sets {
        let (set_v4, set_v6) = list_insertion_sets(index);
        script.push_str(&format!(
            "\tset {set_v4} {{\n\t\ttype ipv4_addr;\n\t\tflags timeout;\n\t\tsize {DYNAMIC_SET_SIZE};\n\t}}\n"
        ));
        script.push_str(&format!(
            "\tset {set_v6} {{\n\t\ttype ipv6_addr;\n\t\tflags timeout;\n\t\tsize {DYNAMIC_SET_SIZE};\n\t}}\n"
        ));
    }
    // Shared sets for default-allowed resolutions: decisions from the
    // default carry no rule, so their addresses land here under an
    // unqualified accept. Only default-allow enforcing policies define
    // them; anything else would leave them unreferenced.
    if input.policy.mode == Mode::Enforce
        && input.policy.effective_default() == DefaultAction::Allow
    {
        let (shared_v4, shared_v6) = insertion_sets(None);
        for (set, addr) in [(&shared_v4, "ipv4_addr"), (&shared_v6, "ipv6_addr")] {
            script.push_str(&format!(
                "\tset {set} {{\n\t\ttype {addr};\n\t\tflags timeout;\n\t\tsize {DYNAMIC_SET_SIZE};\n\t}}\n"
            ));
        }
    }
    // Hardcoded protections beneath policy (mirrors the engine's builtins
    // exactly: metadata, link-local, and loopback unless allowed).
    let (deny_v4, deny_v6) = hardcoded_cidrs(input.host_local_allowed);
    script.push_str(&format!(
        "\tset static_deny_v4 {{\n\t\ttype ipv4_addr;\n\t\tflags interval;\n\t\telements = {{ {} }};\n\t}}\n",
        deny_v4.join(", "),
    ));
    script.push_str(&format!(
        "\tset static_deny_v6 {{\n\t\ttype ipv6_addr;\n\t\tflags interval;\n\t\telements = {{ {} }};\n\t}}\n",
        deny_v6.join(", "),
    ));
    // DoH endpoints, fed by the built-ins: static networks
    // install at apply without a timeout (permanent), while resolved
    // endpoint addresses insert with the answer TTL. Both share the
    // interval flag for CIDR elements and the timeout flag for expiry.
    script.push_str(&format!(
        "\tset doh_v4 {{\n\t\ttype ipv4_addr;\n\t\tflags interval,timeout;\n\t\tsize {DOH_SET_SIZE};\n\t}}\n"
    ));
    script.push_str(&format!(
        "\tset doh_v6 {{\n\t\ttype ipv6_addr;\n\t\tflags interval,timeout;\n\t\tsize {DOH_SET_SIZE};\n\t}}\n"
    ));
    // An operator-owned sinkhole address, reachable on web ports so its
    // block page loads. The default sinkhole needs no set: T3 redirects
    // it to the proxy, whose deny path serves the page.
    if input.policy.dns.on_deny == enclave_netpolicy::policy::OnDeny::Sinkhole {
        match input.policy.dns.sinkhole_address {
            Some(std::net::IpAddr::V4(addr)) => {
                script.push_str(&format!(
                    "\tset sinkhole_v4 {{\n\t\ttype ipv4_addr;\n\t\tflags interval;\n\t\telements = {{ {addr}/32 }};\n\t}}\n"
                ));
            }
            Some(std::net::IpAddr::V6(addr)) => {
                script.push_str(&format!(
                    "\tset sinkhole_v6 {{\n\t\ttype ipv6_addr;\n\t\tflags interval;\n\t\telements = {{ {addr}/128 }};\n\t}}\n"
                ));
            }
            None => {}
        }
    }
}

/// The hardcoded ranges, matching `decide::builtin_deny` exactly: cloud
/// metadata, link-local v4/v6, and loopback v4/v6 unless the daemon
/// allows host-local. The cloud metadata /32 sits inside link-local, and
/// interval sets reject overlaps, so link-local alone carries it.
pub(crate) fn hardcoded_cidrs(host_local_allowed: bool) -> (Vec<&'static str>, Vec<&'static str>) {
    let mut v4 = vec!["100.100.100.200/32", "169.254.0.0/16"];
    let mut v6 = vec!["fd00:ec2::fe/128", "fe80::/10"];
    if !host_local_allowed {
        v4.push("127.0.0.0/8");
        v6.push("::1/128");
    }
    (v4, v6)
}

/// Drop duplicate and covered networks: interval sets reject overlaps,
/// and a covered network matches nothing its cover does not.
pub(crate) fn minimal_cover(
    cidrs: &[enclave_netpolicy::cidr::CidrRule],
) -> Vec<&enclave_netpolicy::cidr::CidrRule> {
    let mut kept: Vec<&enclave_netpolicy::cidr::CidrRule> = Vec::with_capacity(cidrs.len());
    for cidr in cidrs {
        if kept.iter().any(|held| *held == cidr) {
            continue;
        }
        if kept.iter().any(|held| held.covers(cidr)) {
            continue;
        }
        kept.retain(|held| !cidr.covers(held));
        kept.push(cidr);
    }
    kept
}
