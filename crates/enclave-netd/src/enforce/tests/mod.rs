use super::cache::CacheKey;
use super::*;

use std::collections::{BTreeMap, HashMap};
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::unix::net::UnixStream;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use enclave_netpolicy::compiler::{compile, RawPolicyBundle};
use enclave_netpolicy::decide::Reason;
use enclave_netpolicy::policy::{
    AdminFlags, CnameMode, DefaultAction, DnsPolicy, Layer, Mode, OnDeny, RawIngressPolicy,
    RawLayerDocument,
};
use enclave_netpolicy::rule::{Action, Protocol, RawRule};

use super::super::control::{read_line, send_line, DaemonToNetd, ForwarderStats, NetdToDaemon};
use super::super::dns_wire;
use super::super::record::{DecisionRecord, RecordVerdict};

const WORKSPACE: &str = "10.200.0.10";

mod cache;
mod cname;
mod deny;
mod doh;
mod forward;
mod insert;
mod rebind;
mod support;
mod v6;

pub(super) use support::{
    a_answer, allow_cidrs, allow_rule, allowlist_bundle, ask, bundle, deny_rule, doh_bundle,
    harness, harness_split, harness_with, install_doh, next_record, peer, query_packet, rr,
    wire_name, workspace_policy, workspace_policy_doh, workspace_policy_v6,
};
