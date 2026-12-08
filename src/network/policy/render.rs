use super::*;

impl WorkspaceNetworkPolicy {
    pub fn restore_script(&self) -> String {
        format!("*filter\n{}COMMIT\n", self.chain_section())
    }

    pub fn chain_section(&self) -> String {
        if !self.requires_rules() {
            return String::new();
        }
        let chain = "ENCLAVE_EGRESS";
        let ingress = "ENCLAVE_INGRESS";
        let mut script = format!(
            ":{chain} - [0:0]\n:{ingress} - [0:0]\n\
             -A {chain} -o lo -j ACCEPT\n\
             -A {chain} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
        );
        // DNS handling mirrors the nft backend: Disabled drops port 53
        // outright, Proxy with FQDN rules admits only the gateway resolver
        // (the proxy owns resolution), otherwise configured resolvers pass.
        match self.dns.mode {
            DnsMode::Disabled => {
                script.push_str(&format!(
                    "-A {chain} -p udp --dport 53 -j DROP\n\
                     -A {chain} -p tcp --dport 53 -j DROP\n"
                ));
            }
            DnsMode::Proxy if self.has_fqdn() => {
                script.push_str(&format!(
                    "-A {chain} -d {} -p udp --dport 53 -j ACCEPT\n\
                     -A {chain} -d {} -p tcp --dport 53 -j ACCEPT\n",
                    ipam::GATEWAY_IP,
                    ipam::GATEWAY_IP
                ));
            }
            DnsMode::Proxy | DnsMode::Host => {
                if !self.egress.is_empty() {
                    let mut resolvers = vec![ipam::GATEWAY_IP.to_string()];
                    resolvers.extend(crate::network::dns::resolver_ips().into_iter().filter_map(
                        |address| match address {
                            IpAddr::V4(address) => Some(address.to_string()),
                            IpAddr::V6(_) => None,
                        },
                    ));
                    resolvers.sort();
                    resolvers.dedup();
                    for resolver in resolvers {
                        script.push_str(&format!(
                            "-A {chain} -d {resolver} -p udp --dport 53 -j ACCEPT\n\
                             -A {chain} -d {resolver} -p tcp --dport 53 -j ACCEPT\n"
                        ));
                    }
                }
            }
        }
        for rule in &self.egress {
            let target = match rule.action {
                EgressAction::Allow => "ACCEPT",
                EgressAction::Deny => "DROP",
            };
            let destinations = if rule.to.is_empty() {
                vec![None]
            } else {
                rule.to.iter().map(|target| Some(target.as_str())).collect()
            };
            for destination in destinations {
                if rule.ports.is_empty() {
                    // Protocol-only rules (legacy fallback) still constrain
                    // the protocol; a bare match would widen them to any.
                    let proto = rule
                        .protocol
                        .as_deref()
                        .map(|protocol| format!(" -p {protocol}"))
                        .unwrap_or_default();
                    script.push_str(&format!(
                        "-A {chain}{}{proto} -j {target}\n",
                        destination
                            .map(|destination| format!(" -d {destination}"))
                            .unwrap_or_default()
                    ));
                    continue;
                }
                let protocol = rule.protocol.as_deref().unwrap_or("tcp");
                for port in &rule.ports {
                    script.push_str(&format!(
                        "-A {chain}{} -p {protocol} --dport {port} -j {target}\n",
                        destination
                            .map(|destination| format!(" -d {destination}"))
                            .unwrap_or_default()
                    ));
                }
            }
        }
        if let Some(max) = self.limits.max_connections {
            // Per-source concurrent NEW connections (the workspace IP inside
            // its netns). The nft backend counts per destination instead;
            // connlimit is the iptables-native form of the same ceiling and
            // errs stricter.
            script.push_str(&format!(
                "-A {chain} -m conntrack --ctstate NEW -m connlimit --connlimit-above {max} --connlimit-mask 32 -j DROP\n"
            ));
        }
        if self.default == PolicyDefault::Deny {
            script.push_str(&format!("-A {chain} -j DROP\n"));
        }
        if !self.ingress.is_empty() {
            script.push_str(&format!(
                "-A {ingress} -i lo -j ACCEPT\n\
                 -A {ingress} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
            ));
            for rule in &self.ingress {
                let sources = if rule.from.is_empty() {
                    vec![None]
                } else {
                    rule.from
                        .iter()
                        .map(|source| Some(source.as_str()))
                        .collect()
                };
                let protocol = rule.protocol.as_deref();
                for source in sources {
                    if protocol.is_none() || rule.ports.is_empty() {
                        script.push_str(&format!(
                            "-A {ingress}{} -j ACCEPT\n",
                            source
                                .map(|source| format!(" -s {source}"))
                                .unwrap_or_default()
                        ));
                        continue;
                    }
                    for port in &rule.ports {
                        script.push_str(&format!(
                            "-A {ingress}{} -p {} --dport {port} -j ACCEPT\n",
                            source
                                .map(|source| format!(" -s {source}"))
                                .unwrap_or_default(),
                            protocol.unwrap_or("tcp")
                        ));
                    }
                }
            }
            script.push_str(&format!("-A {ingress} -j DROP\n-A INPUT -j {ingress}\n"));
        }
        script.push_str(&format!("-A OUTPUT -j {chain}\n"));
        script
    }
}
