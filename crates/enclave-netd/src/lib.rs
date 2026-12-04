//! `enclave-netd`: the network policy enforcer, a separate process.
//!
//! `netd` handles untrusted bytes — DNS packets today, TLS ClientHello and
//! HTTP tomorrow — so it runs isolated from the daemon and talks to it over
//! a narrow Unix-socket control channel. N0 runs it as a monitor-only DNS
//! forwarder: every query is forwarded upstream untouched and logged, never
//! blocked.

pub mod control;
pub mod dns_wire;
pub mod forwarder;
pub mod record;
pub mod run;
