//! The decision log record (PRD 20.1), shared by `netd` and the daemon.
//!
//! `netd` fills what it observes (timestamp, tier, verdict, name, upstream
//! latency, ...); the daemon stamps attribution on ingest (`seq`, project,
//! sandbox, workspace, `policy_generation`). Fields beyond the PRD example —
//! `qtype`, `answers`, `client_ip`, `upstream_ms` — earn their keep: the
//! daemon attributes records by source IP, and learn mode needs the resolved
//! addresses.

use std::net::{IpAddr, SocketAddr};

use enclave_netpolicy::decide::{Reason, Tier};
use enclave_netpolicy::policy::{Layer, Mode};
use enclave_netpolicy::rule::Protocol;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordVerdict {
    Allow,
    Deny,
    WouldDeny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    /// Daemon-assigned ingest sequence. `None` on the wire from `netd`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// RFC 3339 with millis, stamped by `netd` when the query arrived.
    pub ts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    pub tier: Tier,
    pub verdict: RecordVerdict,
    pub mode: Mode,
    pub reason: Reason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer: Option<Layer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<String>,
    /// Transport of the observed traffic (`udp`/`tcp` for DNS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
    /// For T2: the upstream resolver that answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// DNS question type (1 = A, 28 = AAAA, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qtype: Option<u16>,
    /// Addresses the answer carried (A + AAAA).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<String>,
    /// Querier's source address; the daemon attributes from this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<IpAddr>,
    /// Upstream round-trip, milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_out: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

impl DecisionRecord {
    /// A monitor-mode DNS observation: forwarded, never blocked.
    pub fn monitor_dns(
        name: String,
        qtype: u16,
        client: IpAddr,
        transport: Protocol,
        upstream: SocketAddr,
    ) -> Self {
        Self {
            seq: None,
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            project: None,
            sandbox: None,
            workspace: None,
            tier: Tier::T2,
            verdict: RecordVerdict::Allow,
            mode: Mode::Monitor,
            reason: Reason::Default,
            rule_id: None,
            layer: None,
            list: None,
            protocol: Some(transport),
            dst_ip: Some(upstream.ip()),
            dst_port: Some(upstream.port()),
            name: Some(name),
            qtype: Some(qtype),
            answers: Vec::new(),
            client_ip: Some(client),
            upstream_ms: None,
            url: None,
            method: None,
            bytes_out: None,
            bytes_in: None,
            duration_ms: None,
            policy_generation: None,
            operation_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitor_records_serialize_to_the_prd_shape() {
        let mut record = DecisionRecord::monitor_dns(
            "example.com".to_string(),
            1,
            "10.200.0.10".parse().unwrap(),
            Protocol::Udp,
            "1.1.1.1:53".parse().unwrap(),
        );
        record.seq = Some(7);
        record.workspace = Some("coder".to_string());
        record.answers = vec!["93.184.216.34".to_string()];
        record.upstream_ms = Some(12);
        let json = serde_json::to_value(&record).expect("serializes");
        assert_eq!(json["seq"], 7);
        assert_eq!(json["tier"], "T2");
        assert_eq!(json["verdict"], "allow");
        assert_eq!(json["mode"], "monitor");
        assert_eq!(json["reason"], "default");
        assert_eq!(json["name"], "example.com");
        assert_eq!(json["qtype"], 1);
        assert_eq!(json["answers"], serde_json::json!(["93.184.216.34"]));
        assert!(json.get("rule_id").is_none());
        assert!(json.get("url").is_none());
    }
}
