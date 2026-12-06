//! Selective TLS interception: terminate, filter, re-originate.
//!
//! At Url enforcement, TLS flows to hosts named by https-scheme URL
//! rules are intercepted: `netd` terminates the client's handshake
//! with a short-lived leaf from the local CA, filters the decrypted
//! HTTP per request (T4), and originates a verified upstream leg.
//! Everything else spliced opaque as before.
//!
//! Selection is conservative by construction: interception engages
//! only for normalized SNIs with a live https (or scheme-any) URL
//! rule covering the host, minus `tls.no_intercept` exclusions.
//! ECH hides the inner host, so it never intercepts (deny, like the
//! T3 default). Upstream certificates verify against the host native
//! roots plus `ENCLAVE_EXTRA_ROOTS` (enterprise CAs); there is no
//! blind-trust mode. Both legs negotiate HTTP/1.1 only: the filter
//! frames h1, and anything else fails closed after the handshake
//! instead of flowing unjudged.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use enclave_netpolicy::name::NormalizedName;
use enclave_netpolicy::pattern::DomainPattern;
use enclave_netpolicy::policy::Policy;
use enclave_netpolicy::rule::{Action, EnforcementLevel};
use enclave_netpolicy::url::Scheme;

/// Extra trust anchors (PEM bundle) added to the native roots for
/// upstream verification. Enterprises with a private PKI point here;
/// tests point at their fixture CA. Additive only: native trust is
/// never removed.
pub const EXTRA_ROOTS_ENV: &str = "ENCLAVE_EXTRA_ROOTS";
/// How long an issued leaf stays cached (well inside its 30 days).
/// Half the 24-hour leaf validity, so a served leaf always has at
/// least twelve hours of life left.
const LEAF_CACHE_TTL: Duration = Duration::from_secs(12 * 3600);
/// Hard cap on cached leaves. Distinct fresh SNIs could otherwise
/// grow the map without bound (a client-triggered memory vector);
/// past the cap the oldest entries evict regardless of TTL.
const LEAF_CACHE_MAX: usize = 4096;
/// The only ALPN the interception offers or accepts: the filter
/// frames HTTP/1.1 and nothing else.
const ALPN_H1: &[u8] = b"http/1.1";

struct CachedLeaf {
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    // `PrivateKeyDer` is not Clone (use `clone_key`); no derive here.
    // Zeroized on eviction: the wrapper wipes the key bytes on drop.
    key: zeroize::Zeroizing<rustls::pki_types::PrivateKeyDer<'static>>,
    issued_at: Instant,
}

/// Interception state: the CA location, a leaf cache, and the
/// verified upstream client config. Shared across the workspaces of
/// one project CA: leaves and roots are per-SNI, never per-workspace.
pub struct TlsInterception {
    ca: (PathBuf, PathBuf),
    leaves: Mutex<HashMap<String, CachedLeaf>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    client_config: Arc<rustls::ClientConfig>,
}

impl TlsInterception {
    /// Load the CA paths and build the verified upstream config.
    /// Reads only: the daemon owns CA creation, so a missing CA here
    /// fails interception closed (deny) instead of forking trust.
    pub fn new(ca_dir: &Path) -> anyhow::Result<Self> {
        let ca = (
            enclave_ca::issuer_cert_path(ca_dir),
            enclave_ca::issuer_key_path(ca_dir),
        );
        if !ca.0.is_file() || !ca.1.is_file() {
            anyhow::bail!("interception issuer missing at {}", ca.0.display());
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        if !native.errors.is_empty() {
            eprintln!("netd: {} native root load errors", native.errors.len());
        }
        let (added, ignored) = roots.add_parsable_certificates(native.certs);
        if roots.is_empty() {
            anyhow::bail!("no usable native roots ({added} added, {ignored} ignored)");
        }
        if let Some(extra) = std::env::var_os(EXTRA_ROOTS_ENV) {
            let path = PathBuf::from(&extra);
            let pem = std::fs::read(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let mut cursor = std::io::BufReader::new(&pem[..]);
            let certs: Vec<_> = rustls_pemfile::certs(&mut cursor)
                .collect::<Result<_, _>>()
                .with_context(|| format!("failed to parse {}", path.display()))?;
            let (added, ignored) = roots.add_parsable_certificates(certs);
            eprintln!("netd: interception loaded {added} extra roots ({ignored} ignored)");
        }
        let client_config = Self::client_config_with_roots(&provider, roots)?;
        Ok(Self {
            ca,
            leaves: Mutex::new(HashMap::new()),
            provider,
            client_config: Arc::new(client_config),
        })
    }

    fn client_config_with_roots(
        provider: &Arc<rustls::crypto::CryptoProvider>,
        roots: rustls::RootCertStore,
    ) -> anyhow::Result<rustls::ClientConfig> {
        let mut client_config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|error| anyhow::anyhow!("bad TLS versions: {error:?}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_config.alpn_protocols = vec![ALPN_H1.to_vec()];
        Ok(client_config)
    }

    /// Test interception over an explicit root store (native roots
    /// vary by host; tests pin their fixture CA).
    #[cfg(test)]
    pub fn with_roots_for_test(
        ca: (PathBuf, PathBuf),
        roots: rustls::RootCertStore,
    ) -> anyhow::Result<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_config = Self::client_config_with_roots(&provider, roots)?;
        Ok(Self {
            ca,
            leaves: Mutex::new(HashMap::new()),
            provider,
            client_config: Arc::new(client_config),
        })
    }

    /// Whether `sni` intercepts under `policy`: Url enforcement, a
    /// live https (or scheme-any) URL rule covering the host, and no
    /// `no_intercept` exclusion. Unparseable exclusions skip toward
    /// interception (more inspection, never less); the daemon rejects
    /// them at store time, so skips only bite hand-edited state.
    /// Pure over the policy: the CA only matters afterwards, when a
    /// `Go` needs a leaf.
    pub fn should_intercept(policy: &Policy, sni: &NormalizedName) -> bool {
        if policy.enforcement < EnforcementLevel::Url {
            return false;
        }
        let excluded =
            policy.tls.no_intercept.iter().any(|pattern| {
                DomainPattern::parse(pattern).is_ok_and(|parsed| parsed.matches(sni))
            });
        if excluded {
            return false;
        }
        policy.layers.values().any(|layer| {
            layer.rules.iter().any(|rule| {
                matches!(rule.action, Action::Allow | Action::Deny)
                    && rule.urls.iter().any(|pattern| {
                        matches!(pattern.scheme, Scheme::Https | Scheme::Any)
                            && pattern.host.matches(sni)
                    })
            })
        })
    }

    /// A leaf for `sni`, cached for half its validity. Issues
    /// through the local issuer on a cold cache.
    pub fn leaf_for(
        &self,
        sni: &str,
    ) -> anyhow::Result<(
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )> {
        if let Ok(cache) = self.leaves.lock() {
            if let Some(hit) = cache.get(sni) {
                if hit.issued_at.elapsed() < LEAF_CACHE_TTL {
                    return Ok((hit.chain.clone(), hit.key.clone_key()));
                }
            }
        }
        let (leaf_pem, key_pem) = enclave_ca::issue_leaf(&self.ca, sni)?;
        let mut cert_cursor = std::io::BufReader::new(leaf_pem.as_bytes());
        let chain: Vec<_> = rustls_pemfile::certs(&mut cert_cursor)
            .collect::<Result<_, _>>()
            .map_err(|error| anyhow::anyhow!("leaf PEM unreadable: {error}"))?;
        let mut key_cursor = std::io::BufReader::new(key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_cursor)
            .map_err(|error| anyhow::anyhow!("leaf key unreadable: {error}"))?
            .ok_or_else(|| anyhow::anyhow!("leaf key missing"))?;
        if let Ok(mut cache) = self.leaves.lock() {
            cache.insert(
                sni.to_string(),
                CachedLeaf {
                    chain: chain.clone(),
                    key: zeroize::Zeroizing::new(key.clone_key()),
                    issued_at: Instant::now(),
                },
            );
            if cache.len() > LEAF_CACHE_MAX {
                let now = Instant::now();
                cache.retain(|_, leaf| now.duration_since(leaf.issued_at) < LEAF_CACHE_TTL);
                // Fresh-only floods survive expiry pruning: evict the
                // oldest until the cap holds, so the map stays bounded
                // no matter how many distinct SNIs arrive.
                while cache.len() > LEAF_CACHE_MAX {
                    let oldest = cache
                        .iter()
                        .min_by_key(|(_, leaf)| leaf.issued_at)
                        .map(|(name, _)| name.clone());
                    let Some(oldest) = oldest else {
                        break;
                    };
                    cache.remove(&oldest);
                }
            }
        }
        Ok((chain, key))
    }

    /// A server config presenting `leaf` with HTTP/1.1 ALPN.
    pub fn server_config(
        &self,
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> anyhow::Result<rustls::ServerConfig> {
        let mut config = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|error| anyhow::anyhow!("bad TLS versions: {error:?}"))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|error| anyhow::anyhow!("bad leaf: {error:?}"))?;
        config.alpn_protocols = vec![ALPN_H1.to_vec()];
        Ok(config)
    }

    pub fn client_config(&self) -> &Arc<rustls::ClientConfig> {
        &self.client_config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use enclave_netpolicy::compiler::{compile, RawPolicyBundle};
    use enclave_netpolicy::policy::{AdminFlags, DefaultAction, Layer, Mode, RawLayerDocument};
    use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};

    fn issuer_paths(dir: &Path, hosts: &[&str]) -> (PathBuf, PathBuf) {
        enclave_ca::ensure_ca(dir).expect("ca");
        let hosts: Vec<String> = hosts.iter().map(|host| host.to_string()).collect();
        enclave_ca::refresh_issuer(dir, &hosts).expect("issuer");
        (
            enclave_ca::issuer_cert_path(dir),
            enclave_ca::issuer_key_path(dir),
        )
    }

    fn raw_rule(id: &str, action: Action, urls: &[&str]) -> RawRule {
        RawRule {
            id: Some(id.to_string()),
            action,
            domains: Vec::new(),
            urls: urls.iter().map(ToString::to_string).collect(),
            cidrs: Vec::new(),
            ports: Vec::new(),
            protocol: None,
            methods: Vec::new(),
            enforcement: None,
            comment: None,
            expires_at: None,
            labels: std::collections::BTreeMap::new(),
        }
    }

    fn policy_with(
        rules: Vec<RawRule>,
        enforcement: EnforcementLevel,
        no_intercept: &[&str],
    ) -> Policy {
        let mut layers = std::collections::BTreeMap::new();
        layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules,
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: Default::default(),
            },
        );
        let mut bundle = RawPolicyBundle {
            layers,
            mode: Mode::Enforce,
            enforcement,
            dns: Default::default(),
            response: Default::default(),
            quic: Default::default(),
            tls: Default::default(),
        };
        bundle.tls.no_intercept = no_intercept.iter().map(ToString::to_string).collect();
        compile(bundle, AdminFlags::default())
            .expect("compiles")
            .policy
    }

    fn name(host: &str) -> NormalizedName {
        enclave_netpolicy::name::normalize_name(host).unwrap()
    }

    #[test]
    fn interception_needs_url_level_and_https_hosts() {
        let https = raw_rule("files", Action::Allow, &["https://files.test/pub/**"]);
        let below = policy_with(vec![https.clone()], EnforcementLevel::Sni, &[]);
        assert!(!TlsInterception::should_intercept(
            &below,
            &name("files.test")
        ));
        let at_url = policy_with(vec![https], EnforcementLevel::Url, &[]);
        assert!(TlsInterception::should_intercept(
            &at_url,
            &name("files.test")
        ));
        assert!(!TlsInterception::should_intercept(
            &at_url,
            &name("other.test")
        ));
        // Deny rules intercept too (their paths can only judge inside).
        let deny = raw_rule("nope", Action::Deny, &["https://evil.test/**"]);
        let policy = policy_with(vec![deny], EnforcementLevel::Url, &[]);
        assert!(TlsInterception::should_intercept(
            &policy,
            &name("evil.test")
        ));
        // Plain http URL rules never intercept: nothing to decrypt.
        let plain = raw_rule("plain", Action::Allow, &["http://plain.test/**"]);
        let policy = policy_with(vec![plain], EnforcementLevel::Url, &[]);
        assert!(!TlsInterception::should_intercept(
            &policy,
            &name("plain.test")
        ));
    }

    #[test]
    fn exclusions_win_and_garbage_skips_closed() {
        let https = raw_rule("files", Action::Allow, &["https://files.test/pub/**"]);
        let excluded = policy_with(vec![https.clone()], EnforcementLevel::Url, &["*.test"]);
        assert!(!TlsInterception::should_intercept(
            &excluded,
            &name("files.test")
        ));
        let other = policy_with(vec![https.clone()], EnforcementLevel::Url, &["other.test"]);
        assert!(TlsInterception::should_intercept(
            &other,
            &name("files.test")
        ));
        // Unparseable exclusions skip toward interception (the daemon
        // rejects them at store; this only bites hand-edited state).
        let garbage = policy_with(vec![https], EnforcementLevel::Url, &["not a host!!"]);
        assert!(TlsInterception::should_intercept(
            &garbage,
            &name("files.test")
        ));
    }

    #[test]
    fn both_legs_offer_http11_only() {
        // h1-only, both directions: the filter speaks HTTP/1.1, so the
        // handshake must never negotiate anything else.
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let config =
            TlsInterception::client_config_with_roots(&provider, rustls::RootCertStore::empty())
                .expect("client config builds");
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);

        let dir = std::env::temp_dir().join(format!("enclave-alpn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let ca_paths = issuer_paths(&dir, &["o.test"]);
        let interception =
            TlsInterception::with_roots_for_test(ca_paths, rustls::RootCertStore::empty())
                .expect("interception builds");
        let (leaf_pem, key_pem) = enclave_ca::issue_leaf(&interception.ca, "o.test").expect("leaf");
        let mut cert_cursor = std::io::BufReader::new(leaf_pem.as_bytes());
        let chain: Vec<_> = rustls_pemfile::certs(&mut cert_cursor)
            .collect::<Result<_, _>>()
            .expect("chain parses");
        let mut key_cursor = std::io::BufReader::new(key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_cursor)
            .expect("key parses")
            .expect("key present");
        let server = interception
            .server_config(chain, key)
            .expect("server config builds");
        assert_eq!(server.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaf_cache_evicts_oldest_past_the_cap() {
        let dir = std::env::temp_dir().join(format!("enclave-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let ca_paths = issuer_paths(&dir, &["seed.test"]);
        let interception =
            TlsInterception::with_roots_for_test(ca_paths, rustls::RootCertStore::empty())
                .expect("interception builds");
        // One real issuance, cloned across filler keys with staggered
        // ages so the oldest is unambiguous.
        let (chain, key) = interception.leaf_for("seed.test").expect("seed leaf");
        let now = Instant::now();
        {
            let mut cache = interception.leaves.lock().expect("cache lock");
            for index in 0..LEAF_CACHE_MAX {
                cache.insert(
                    format!("fill-{index}.test"),
                    CachedLeaf {
                        chain: chain.clone(),
                        key: zeroize::Zeroizing::new(key.clone_key()),
                        issued_at: now - Duration::from_secs(index as u64),
                    },
                );
            }
        }
        interception.leaf_for("fresh.test").expect("fresh leaf");
        let cache = interception.leaves.lock().expect("cache lock");
        assert!(cache.len() <= LEAF_CACHE_MAX, "cap must hold");
        assert!(cache.contains_key("fresh.test"), "newest must survive");
        assert!(
            !cache.contains_key(&format!("fill-{}.test", LEAF_CACHE_MAX - 1)),
            "oldest filler must evict"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
