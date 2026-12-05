//! Network policy model: grammars, normalizers, and the layered decision engine.
//!
//! This crate is pure and dependency-light on purpose: the daemon, the
//! `enclave-netd` enforcer, the offline `explain` path, and the fuzzers all
//! share this one implementation of what a policy means, so a decision can
//! never disagree with its own explanation.

pub mod cidr;
pub mod compiler;
pub mod decide;
pub mod lists;
pub mod name;
pub mod pattern;
pub mod peek;
pub mod policy;
pub mod policy_file;
pub mod preset;
pub mod psl;
pub mod rule;
pub mod url;
