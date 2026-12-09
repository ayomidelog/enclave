use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use super::PluginView;

const DEFAULT_CACHE_SECS: u64 = 60;
const MAX_CACHE_SECS: u64 = 3600;

struct CachedToken {
    token: String,
    expires: Instant,
}

pub(crate) fn tokens(
    state_dir: &Path,
    owner: Option<&str>,
    providers: &[String],
) -> BTreeMap<String, String> {
    if providers.is_empty() {
        return BTreeMap::new();
    }
    let plugins = match super::list(state_dir) {
        Ok(plugins) => plugins,
        Err(error) => {
            tracing::warn!("failed to discover auth plugins: {error:#}");
            return BTreeMap::new();
        }
    };
    let mut tokens = BTreeMap::new();
    for provider in providers {
        let Some(plugin) = plugins.iter().find(|plugin| {
            plugin.enabled
                && plugin.kind == "auth"
                && plugin
                    .providers
                    .iter()
                    .any(|candidate| candidate == provider)
        }) else {
            continue;
        };
        if !plugin
            .permissions
            .secrets_read
            .iter()
            .any(|allowed| allowed == provider)
        {
            let message = format!(
                "auth plugin {} has no permission for provider {provider}",
                plugin.name
            );
            let _ = super::logs::append(state_dir, &plugin.name, &message);
            tracing::warn!("{message}");
            crate::auth::AuthManager::new(state_dir.to_path_buf()).audit_plugin_denial(
                owner,
                provider,
                &plugin.name,
            );
            continue;
        }
        match token_for(state_dir, plugin, owner, provider) {
            Ok(Some(token)) => {
                tokens.insert(provider.clone(), token);
            }
            Ok(None) => {}
            Err(error) => {
                let _ = super::logs::append(
                    state_dir,
                    &plugin.name,
                    &format!("auth token fetch for {provider} failed: {error:#}"),
                );
                tracing::warn!(
                    "auth plugin {} failed to provide '{}': {error:#}",
                    plugin.name,
                    provider
                );
            }
        }
    }
    tokens
}

fn token_for(
    state_dir: &Path,
    plugin: &PluginView,
    owner: Option<&str>,
    provider: &str,
) -> Result<Option<String>> {
    let key = format!(
        "{}\0{}\0{}",
        plugin.path,
        provider,
        owner.unwrap_or_default()
    );
    {
        let mut cache = cache().lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = cache.get(&key) {
            if entry.expires > Instant::now() {
                return Ok(Some(entry.token.clone()));
            }
            // Expired entries are evicted on sight: the cache previously
            // grew without bound keyed by plugin+provider+owner.
            cache.remove(&key);
        }
    }

    let request = serde_json::json!({
        "method": "auth.token",
        "params": {
            "provider": provider,
            "owner": owner,
        },
    });
    let response = super::supervisor::global().call(state_dir, plugin, &request)?;
    if let Some(error) = response.get("error") {
        bail!("auth plugin returned an error: {error}");
    }
    let result = response
        .get("result")
        .ok_or_else(|| anyhow::anyhow!("auth plugin response has no result"))?;
    let token = result
        .get("token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| anyhow::anyhow!("auth plugin response has no token"))?
        .to_string();
    let seconds = result
        .get("expires_in_secs")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(DEFAULT_CACHE_SECS)
        .clamp(1, MAX_CACHE_SECS);
    let mut cache = cache().lock().unwrap_or_else(|error| error.into_inner());
    let now = Instant::now();
    cache.retain(|_, entry| entry.expires > now);
    cache.insert(
        key,
        CachedToken {
            token: token.clone(),
            expires: Instant::now() + Duration::from_secs(seconds),
        },
    );
    Ok(Some(token))
}

fn cache() -> &'static Mutex<BTreeMap<String, CachedToken>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, CachedToken>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(super) fn clear_cache() {
    cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
}

/// The variable a custom provider is exported as, from the enabled plugin
/// that declares it. Built-ins are resolved by the auth table instead.
pub(crate) fn custom_env_var(state_dir: &Path, provider: &str) -> Option<String> {
    let plugins = super::list(state_dir).ok()?;
    plugins.iter().find_map(|plugin| {
        if !plugin.enabled || plugin.kind != "auth" {
            return None;
        }
        if !plugin.providers.iter().any(|name| name == provider) {
            return None;
        }
        plugin.provider_env.get(provider).cloned()
    })
}

#[cfg(test)]
pub(super) fn permission_granted(plugin: &PluginView, provider: &str) -> bool {
    plugin.kind == "auth"
        && plugin
            .providers
            .iter()
            .any(|candidate| candidate == provider)
        && plugin
            .permissions
            .secrets_read
            .iter()
            .any(|allowed| allowed == provider)
}
