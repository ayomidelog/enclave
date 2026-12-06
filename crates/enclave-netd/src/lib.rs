//! `enclave-netd`: the network policy enforcer, a separate process.
//!
//! `netd` handles untrusted bytes — DNS packets today, TLS ClientHello and
//! HTTP tomorrow — so it runs isolated from the daemon and talks to it over
//! a narrow Unix-socket control channel. Workspaces without a pushed
//! policy resolve unfiltered (monitored, never blocked); workspaces with
//! one are evaluated at T2 with answer post-processing and daemon-admitted
//! T1 set insertion.

pub mod control;
pub mod dns_wire;
pub mod enforce;
pub mod fdpass;
pub mod forwarder;
pub mod intercept;
pub mod lockdown;
pub mod proxy;
pub mod record;
pub mod run;
