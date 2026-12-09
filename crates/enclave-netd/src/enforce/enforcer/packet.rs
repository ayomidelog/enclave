use super::*;

/// Addresses a follower reports: re-read from the landed bytes so the
/// record matches what the follower was actually sent.
pub(crate) fn landed_answers(landed: &[u8]) -> Vec<String> {
    let mut answers = Vec::new();
    if let Some(records) = dns_wire::parse_answers(landed) {
        answers.extend(answer_addresses(&records).iter().map(ToString::to_string));
        answers.extend(
            https_hint_addresses(&records)
                .iter()
                .map(ToString::to_string),
        );
    }
    answers
}

/// Answer a denied name per the policy's `on_deny`. Sinkhole answers
/// the effective address (explicit, else the proxy-served default);
/// family mismatches answer empty at the wire layer.
pub(crate) fn deny_response(
    packet: &[u8],
    dns: &enclave_netpolicy::policy::DnsPolicy,
) -> Option<Vec<u8>> {
    match dns.on_deny {
        OnDeny::Nxdomain => dns_wire::nxdomain_response(packet),
        OnDeny::Refused => dns_wire::refused_response(packet),
        OnDeny::Sinkhole => dns_wire::sinkhole_response(packet, dns.effective_sinkhole()),
    }
}

/// Whether the packet carries an additional section (EDNS OPT lives here).
pub(crate) fn has_additional(packet: &[u8]) -> bool {
    packet.len() >= 12 && u16::from_be_bytes([packet[10], packet[11]]) > 0
}

/// Rewrite the query id of a shared response template for one waiter.
pub(crate) fn with_id(template: &[u8], id: u16) -> Vec<u8> {
    let mut response = template.to_vec();
    if response.len() >= 2 {
        response[0..2].copy_from_slice(&id.to_be_bytes());
    }
    response
}
