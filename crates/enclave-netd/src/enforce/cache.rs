use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::types::CACHE_CAP;

#[derive(Hash, PartialEq, Eq, Clone)]
pub(crate) struct CacheKey {
    pub(crate) workspace: IpAddr,
    pub(crate) generation: u64,
    pub(crate) name: String,
    pub(crate) qtype: u16,
}

pub(crate) struct CacheEntry {
    response: Vec<u8>,
    answers: Vec<String>,
    expires: Instant,
}

pub(crate) struct CacheInner {
    pub(crate) map: HashMap<CacheKey, CacheEntry>,
    pub(crate) order: VecDeque<CacheKey>,
}

/// Bounded answer cache. Keys carry the workspace IP and the policy
/// generation, so neither a policy change nor a second workspace can read
/// another policy's answers. Stored responses are templates: each serve
/// rewrites the query id for the waiting querier.
pub struct DnsCache {
    pub(crate) inner: Mutex<CacheInner>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    pub(crate) fn get(&self, key: &CacheKey) -> Option<(Vec<u8>, Vec<String>)> {
        let mut inner = self.inner.lock().ok()?;
        let entry = inner.map.get(key)?;
        if entry.expires <= Instant::now() {
            inner.map.remove(key);
            // Keep the order queue in step: a stale queue entry would let
            // the next put of this key push a duplicate (defeating the
            // dedupe there) and grow the queue per expiry-refresh.
            inner.order.retain(|queued| queued != key);
            return None;
        }
        Some((entry.response.clone(), entry.answers.clone()))
    }

    pub(crate) fn put(
        &self,
        key: CacheKey,
        response: Vec<u8>,
        answers: Vec<String>,
        ttl_secs: u64,
    ) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if inner.map.len() >= CACHE_CAP && !inner.map.contains_key(&key) {
            let now = Instant::now();
            inner.map.retain(|_, entry| entry.expires > now);
            let CacheInner { map, order } = &mut *inner;
            order.retain(|key| map.contains_key(key));
            while map.len() >= CACHE_CAP {
                let Some(oldest) = order.pop_front() else {
                    break;
                };
                map.remove(&oldest);
            }
        }
        // Dedupe: re-putting an existing key must not grow the order
        // queue (or it leaks one entry per refresh, forever).
        if !inner.map.contains_key(&key) {
            inner.order.push_back(key.clone());
        }
        inner.map.insert(
            key,
            CacheEntry {
                response,
                answers,
                expires: Instant::now() + Duration::from_secs(ttl_secs.max(1)),
            },
        );
    }

    /// Drop every entry for `workspace`, across generations. A policy
    /// install re-renders the kernel ruleset (destroying pins), so
    /// serving a cached answer past it would relay without
    /// re-inserting — and same-generation reinstalls share cache keys.
    /// Called on every install and removal.
    pub(crate) fn evict_workspace(&self, workspace: IpAddr) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.map.retain(|key, _| key.workspace != workspace);
        inner.order.retain(|key| key.workspace != workspace);
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) type FlightKey = CacheKey;
