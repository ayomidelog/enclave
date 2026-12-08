//! Minimal DNS packet handling shared by the forwarders.
//!
//! Both the legacy in-daemon proxy and `enclave-netd` forward raw queries
//! upstream and relay the answers, so they only need to read the question,
//! sniff answer addresses (following compression pointers), and build error
//! responses. Anything malformed is dropped rather than answered.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Resource-record types the policy layer interprets.
mod answer;
mod classify;
mod cursor;
mod error;
mod query;
mod rewrite;
mod sniff;
mod stub;

pub use answer::{parse_answers, soa_minimum, AnswerRecord, HttpsHints};
pub use classify::{is_private_answer_ip, is_special_answer_ip, is_unusable_answer_ip};
pub(super) use cursor::{read_name, skip_record};
pub use error::{
    empty_noerror, formerr_response, nxdomain_response, question_count, refused_response,
    server_failure, sinkhole_response,
};
pub use query::{build_a_query, build_aaaa_query, is_response_to, parse_query, rcode, Query};
pub use rewrite::{clamp_answer_ttls, strip_ech};
pub use sniff::{sniff_a_records, sniff_addresses, AddressRecord};
pub use stub::parse_stub_response_addrs;

pub const RTYPE_A: u16 = 1;
pub const RTYPE_CNAME: u16 = 5;
pub const RTYPE_SOA: u16 = 6;
pub const RTYPE_AAAA: u16 = 28;
pub const RTYPE_SVCB: u16 = 64;
pub const RTYPE_HTTPS: u16 = 65;

/// SVCB/HTTPS parameter keys (RFC 9460) the policy layer interprets.
pub const SVC_PARAM_IPV4HINT: u16 = 4;
pub const SVC_PARAM_ECH: u16 = 5;
pub const SVC_PARAM_IPV6HINT: u16 = 6;
/// Private-use key an ECH parameter is renamed to when stripped. Unknown
/// keys must be ignored by clients, so renaming disables ECH without
/// changing any length — unlike deleting the parameter, this cannot disturb
/// compression pointers elsewhere in the packet.
pub const SVC_PARAM_STRIPPED_ECH: u16 = 65280;

#[cfg(test)]
mod tests;
