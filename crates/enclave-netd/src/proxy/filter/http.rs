use super::*;

impl Shared {
    /// One T3-admitted plaintext connection at Url enforcement: filter
    /// every request head by URL and method (T4), relaying allowed
    /// exchanges framed so keep-alive pairs correctly. Each request is
    /// judged on its own Host — a keep-alive host-switch cannot smuggle
    /// past the first request's verdict. Denials answer 403 and close;
    /// soft modes forward with `would_deny` records instead.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn filter_http(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        original: SocketAddr,
        prefix: Vec<u8>,
    ) {
        let dial_started = Instant::now();
        let upstream = match self.fd.dial(workspace, original, CONNECT_TIMEOUT) {
            Ok(upstream) => upstream,
            Err(error) => {
                eprintln!("netd: filter dial to {original} for {peer} failed: {error}");
                self.bump(|stats| stats.upstream_errors += 1);
                return;
            }
        };
        self.observe_handshake(workspace, ProxyMode::Intercept, dial_started.elapsed());
        let idle = policy.compiled.policy.tls.resolve_idle_timeout();
        let _flow = FlowGuard::register(
            &self.flows,
            &self.flow_ids,
            workspace,
            ProxyMode::Intercept,
            &client,
            &upstream,
        );
        let Some(pump) = FilterPump::new(Box::new(client), Box::new(upstream), prefix, idle) else {
            return;
        };
        self.filter_loop(pump, policy, peer, original, RequestScheme::Http);
    }

    /// The per-request judge shared by plaintext and intercepted legs:
    /// build each request's URL, decide at T4, relay or deny. The only
    /// leg difference is the URL scheme (what the transport proved).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn filter_loop(
        &self,
        mut pump: FilterPump,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        original: SocketAddr,
        scheme: RequestScheme,
    ) {
        for _ in 0..MAX_FILTERED_REQUESTS {
            match pump.next_request() {
                Ok(None) => return,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    // Idle keep-alive timeout or the client went away
                    // mid-head: normal connection lifecycle, not a deny.
                    return;
                }
                Err(error) => {
                    eprintln!("netd: filter read for {peer} failed: {error}");
                    self.emit(self.record(
                        policy,
                        RecordVerdict::Deny,
                        Reason::UnknownProtocol,
                        None,
                        None,
                        None,
                        None,
                        Some(original),
                        peer.ip(),
                    ));
                    self.bump(|stats| stats.proxy_denied += 1);
                    return;
                }
                Ok(Some((head, head_bytes))) => {
                    if head.method.eq_ignore_ascii_case("connect") {
                        // CONNECT names no URL and transparent mode has
                        // nothing to tunnel to: never splice. Plaintext
                        // legs get a final 502 like explicit CONNECT
                        // failures; TLS legs cannot carry plaintext, so
                        // they close.
                        self.emit(self.record(
                            policy,
                            RecordVerdict::Deny,
                            Reason::UnknownProtocol,
                            None,
                            None,
                            None,
                            Some(head.method),
                            Some(original),
                            peer.ip(),
                        ));
                        self.bump(|stats| stats.proxy_denied += 1);
                        if scheme == RequestScheme::Http {
                            let body = "cannot tunnel CONNECT on transparent paths\n";
                            let _ = write!(
                                pump.client,
                                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = pump.client.shutdown_both();
                        }
                        return;
                    }
                    let Some((name, url, url_logged)) =
                        self.filter_url(&mut pump, policy, &head, &original, peer, scheme)
                    else {
                        return;
                    };
                    // URL-scoped T4: when URL rules cover the request
                    // host, the request judges against the URL
                    // projection, not the full policy, so a
                    // connection-level CIDR, domain, or list leg cannot
                    // grant a path its URL rules do not cover.
                    // Uncovered hosts and hostless requests keep the
                    // full policy (judged by destination IP).
                    let scope = match (&policy.url_scoped, &name) {
                        (Some(scoped), Some(name))
                            if scoped.layers.values().any(|layer| {
                                layer.rules.iter().any(|rule| {
                                    rule.urls.iter().any(|pattern| pattern.host.matches(name))
                                })
                            }) =>
                        {
                            scoped
                        }
                        _ => &policy.compiled.policy,
                    };
                    let decision = decide(
                        scope,
                        &RequestCtx {
                            tier: Tier::T4,
                            protocol: Some(Protocol::Tcp),
                            dst_ip: Some(original.ip()),
                            dst_port: Some(original.port()),
                            name: name.clone(),
                            url: Some(url),
                            method: Some(head.method.to_ascii_uppercase()),
                            host_local_allowed: policy.host_local_allowed,
                        },
                        &*self.snapshots,
                    );
                    let soft = policy.compiled.policy.mode != Mode::Enforce;
                    if decision.verdict == Verdict::Deny && !soft {
                        self.emit(self.record_t4(
                            policy,
                            RecordVerdict::Deny,
                            decision.reason,
                            Some(decision.terminal.rule_id.clone()),
                            decision.terminal.layer,
                            name.as_ref().map(|name| name.as_str().to_string()),
                            Some(head.method.clone()),
                            Some(original),
                            peer.ip(),
                            url_logged,
                        ));
                        self.bump(|stats| stats.proxy_denied += 1);
                        self.bump(|stats| stats.http_denied += 1);
                        match DenyHow::for_http(
                            &policy.compiled.policy,
                            &head.method,
                            head.host.as_deref().unwrap_or_default(),
                            &head.target,
                        ) {
                            DenyHow::Http403 { request } => {
                                let page = render_http403(
                                    &policy.compiled.policy,
                                    Some(&decision.terminal.rule_id),
                                    decision.terminal.layer,
                                    &policy.workspace_name,
                                    &request,
                                );
                                pump.answer(&page);
                            }
                            DenyHow::Reset => {
                                pump.reset();
                            }
                            _ => {
                                pump.answer(&[]);
                            }
                        }
                        return;
                    }
                    // Hard denies returned above, so a deny here is a
                    // soft-mode `would_deny` with the bytes forwarded.
                    let recorded = if decision.verdict == Verdict::Deny {
                        RecordVerdict::WouldDeny
                    } else {
                        RecordVerdict::Allow
                    };
                    self.emit(self.record_t4(
                        policy,
                        recorded,
                        decision.reason,
                        Some(decision.terminal.rule_id.clone()),
                        decision.terminal.layer,
                        name.as_ref().map(|name| name.as_str().to_string()),
                        Some(head.method.clone()),
                        Some(original),
                        peer.ip(),
                        url_logged,
                    ));
                    self.bump(|stats| stats.http_requests += 1);
                    match pump.relay_exchange(&head, &head_bytes) {
                        Ok(ExchangeEnd::Again) => {}
                        Ok(ExchangeEnd::Close) => return,
                        Ok(ExchangeEnd::Splice) => {
                            pump.into_opaque(&self.shutdown);
                            return;
                        }
                        Err(_) => return,
                    }
                }
            }
        }
    }

    /// Build the decision URL for one filtered request: absolute-form
    /// targets parse directly (and must agree with Host when both are
    /// present); origin-form needs the Host header, else the URL names
    /// the destination IP literally. The scheme is the leg's (what the
    /// transport proved); a crossed absolute-form claims a transport
    /// that did not happen. Returns the decision name (None for IP
    /// URLs), the URL, and the query-stripped URL for records.
    /// Malformed or smuggling-shaped requests answer 400 and None.
    pub(crate) fn filter_url(
        &self,
        pump: &mut FilterPump,
        policy: &Arc<WorkspacePolicy>,
        head: &peek::HttpHead,
        original: &SocketAddr,
        peer: SocketAddr,
        scheme: RequestScheme,
    ) -> Option<(Option<NormalizedName>, RequestUrl, Option<String>)> {
        // Malformed or smuggling-shaped requests answer 400: the
        // framing parsed, but no URL can be judged from it.
        macro_rules! bad {
            () => {{
                self.emit(self.record(
                    policy,
                    RecordVerdict::Deny,
                    Reason::UnknownProtocol,
                    None,
                    None,
                    None,
                    Some(head.method.clone()),
                    Some(*original),
                    peer.ip(),
                ));
                self.bump(|stats| stats.proxy_denied += 1);
                pump.answer(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return None;
            }};
        }
        let scheme_text = match scheme {
            RequestScheme::Http => "http",
            RequestScheme::Https => "https",
        };
        let url = if head.target.contains("://") {
            let Ok(parsed) = RequestUrl::parse(&head.target) else {
                bad!();
            };
            if parsed.scheme != scheme {
                bad!();
            }
            if let Some(host) = head.host.as_deref() {
                // Strip a trailing :port (digits only) or the brackets of a
                // literal IPv6 authority, leaving the bare host to judge.
                // Taking the text after the last colon instead kept the port
                // attached to names (`h.test:80` became `80`) and refused
                // every absolute-form request whose Host carried one.
                let bare = if let Some(rest) = host.strip_prefix('[') {
                    rest.split(']').next().unwrap_or(host)
                } else if let Some((name, port)) = host.rsplit_once(':') {
                    if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
                        name
                    } else {
                        host
                    }
                } else {
                    host
                };
                let matches = match &parsed.host {
                    HostRef::Name(name) => bare.eq_ignore_ascii_case(name.as_str()),
                    HostRef::Ip(ip) => bare.parse::<IpAddr>().is_ok_and(|held| held == *ip),
                };
                // Host/authority mismatch is smuggling: which name
                // would the decision even judge?
                if !matches {
                    bad!();
                }
            }
            parsed
        } else {
            if !head.target.starts_with('/') {
                bad!();
            }
            match head.host.as_deref() {
                Some(host) => {
                    let Ok(parsed) =
                        RequestUrl::parse(&format!("{scheme_text}://{host}{}", head.target))
                    else {
                        bad!();
                    };
                    parsed
                }
                None => {
                    // HTTP/1.0 without Host: judge the destination IP,
                    // never a name the bytes did not carry.
                    let authority = match original.ip() {
                        IpAddr::V4(ip) => ip.to_string(),
                        IpAddr::V6(ip) => format!("[{ip}]"),
                    };
                    let Ok(parsed) = RequestUrl::parse(&format!(
                        "{scheme_text}://{authority}:{}{}",
                        original.port(),
                        head.target
                    )) else {
                        bad!();
                    };
                    parsed
                }
            }
        };
        let name = match &url.host {
            HostRef::Name(name) => Some(name.clone()),
            HostRef::Ip(_) => None,
        };
        // Records carry the URL without its query string: paths decide
        // policy, queries carry user data.
        let default_port = match scheme {
            RequestScheme::Http => 80,
            RequestScheme::Https => 443,
        };
        let authority = match &url.host {
            HostRef::Name(name) => {
                if url.port == default_port {
                    name.as_str().to_string()
                } else {
                    format!("{}:{}", name.as_str(), url.port)
                }
            }
            HostRef::Ip(ip) => format!("{ip}:{}", url.port),
        };
        let logged = format!("{scheme_text}://{authority}{}", url.path_string());
        Some((name, url, Some(logged)))
    }
}
