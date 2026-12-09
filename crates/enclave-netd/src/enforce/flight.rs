use std::collections::HashMap;

use super::cache::FlightKey;
use std::sync::{Arc, Condvar, Mutex};

pub(crate) struct Flight {
    pub(crate) state: Mutex<Option<Option<Vec<u8>>>>,
    pub(crate) cv: Condvar,
}

/// In-flight deduplication: identical concurrent queries share one
/// upstream round-trip. The leader runs the full pipeline (forward,
/// post-process, insert, cache); followers wait for the final bytes and
/// rewrite the query id. A follower that times out queries itself rather
/// than hanging on a stuck leader.
pub struct InFlight {
    map: Mutex<HashMap<FlightKey, Arc<Flight>>>,
}

impl InFlight {
    pub fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Join the flight for `key`: `None` means lead it, `Some` means follow.
    pub(crate) fn join(&self, key: &FlightKey) -> Option<Arc<Flight>> {
        let mut map = self.map.lock().ok()?;
        if let Some(flight) = map.get(key) {
            return Some(Arc::clone(flight));
        }
        let flight = Arc::new(Flight {
            state: Mutex::new(None),
            cv: Condvar::new(),
        });
        map.insert(key.clone(), Arc::clone(&flight));
        None
    }

    /// Land a flight: wake followers with the final bytes (`None` on
    /// failure, in which case followers query themselves).
    pub(crate) fn land(&self, key: &FlightKey, response: Option<Vec<u8>>) {
        let flight = self.map.lock().ok().and_then(|mut map| map.remove(key));
        if let Some(flight) = flight {
            if let Ok(mut state) = flight.state.lock() {
                *state = Some(response);
            }
            flight.cv.notify_all();
        }
    }
}

impl Default for InFlight {
    fn default() -> Self {
        Self::new()
    }
}
