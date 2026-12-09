//! Conntrack revocation for policy narrowing.
//!
//! When a policy change removes access, established flows to the revoked
//! addresses must die: the packet filter's `established` rule would
//! otherwise admit them forever. This module dumps the workspace netns's
//! conntrack table over NETLINK_NETFILTER, matches entries by original
//! destination, and destroys them by conntrack id — the same algorithm
//! `conntrack -D -d` runs, without a host dependency on conntrack-tools.
//!
//! The netns join runs on a dedicated thread: `setns` unshares only the
//! calling thread, so the daemon's own namespace is untouched (asserted
//! by test). Two measured behaviors shape the code:
//!
//! - Conntrack only tracks a netns once a rule references it, so an empty
//!   table is normal, not an error: nothing tracked means nothing to kill.
//! - Destroy-by-id is exact: entries already gone (raced expiry) report
//!   ENOENT and count as revoked, not as failures.

use std::net::IpAddr;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{bail, Context, Result};

const NETLINK_NETFILTER: libc::c_int = 12;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u8 = 0;
const IPCTNL_MSG_CT_GET: u8 = 1;
const IPCTNL_MSG_CT_DELETE: u8 = 2;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_ID: u16 = 12;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;

const AF_UNSPEC: u8 = 0;

/// One conntrack entry's revocable identity: what it runs to and how to
/// address it for deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    id: u32,
    family: u8,
    proto: u8,
    dst: IpAddr,
}

/// What one revocation pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevocationReport {
    /// Table entries inspected.
    pub entries_seen: u64,
    /// Entries destroyed or already gone.
    pub deleted: u64,
}

/// Delete flows the predicate condemns from the namespace of `pid`.
///
/// One dump, one pass: entries the predicate keeps are untouched, so a
/// widening change that condemns nothing terminates nothing. Matches the
/// original destination only: egress revocation kills what the workspace
/// opened toward revoked addresses.
pub fn revoke_where(
    pid: u32,
    condemn: &(dyn Fn(IpAddr) -> bool + Sync),
) -> Result<RevocationReport> {
    let path = format!("/proc/{pid}/ns/net");
    let netns =
        std::fs::File::open(&path).with_context(|| format!("failed to open netns of pid {pid}"))?;
    // Scoped thread: the predicate borrows the caller's policy, and the
    // scope joins before returning, so no 'static bound is needed.
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name(format!("enclave-revoke-{pid}"))
            .spawn_scoped(scope, || revoke_in_netns(&netns, condemn))
            .context("failed to spawn revocation thread")?;
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("revocation thread panicked"))?
    })
}

/// Join `netns` on this thread and run the dump/match/destroy pass.
/// Runs on a dedicated thread the caller throws away.
fn revoke_in_netns(
    netns: &std::fs::File,
    condemn: &(dyn Fn(IpAddr) -> bool + Sync),
) -> Result<RevocationReport> {
    let joined = unsafe { libc::setns(netns.as_raw_fd(), libc::CLONE_NEWNET) };
    if joined != 0 {
        bail!(
            "failed to join workspace netns: {}",
            std::io::Error::last_os_error()
        );
    }
    let mut socket = Netlink::connect().context("failed to open netlink")?;
    // Dumps occasionally stall without DONE when entries expire
    // mid-iteration (observed live); a fresh dump sails through once the
    // churn settles, so retry before failing loud.
    let mut entries = None;
    let mut last_error = None;
    for _ in 0..3 {
        match socket.dump() {
            Ok(found) => {
                entries = Some(found);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let entries = entries.ok_or_else(|| {
        last_error.unwrap_or_else(|| anyhow::anyhow!("failed to dump conntrack table"))
    })?;
    let mut report = RevocationReport {
        entries_seen: entries.len() as u64,
        deleted: 0,
    };
    // A hard destroy failure must not abandon the remaining condemned
    // flows: collect failures and report them aggregated at the end, with
    // the count already deleted in the message.
    let mut failures: Vec<String> = Vec::new();
    for entry in &entries {
        if condemn(entry.dst) {
            match socket.destroy(entry) {
                Ok(()) => report.deleted += 1,
                Err(error) => {
                    tracing::warn!("failed to destroy conntrack flow {}: {error:#}", entry.dst);
                    failures.push(format!("{}: {error:#}", entry.dst));
                }
            }
        }
    }
    if !failures.is_empty() {
        bail!(
            "failed to destroy {} of {} condemned conntrack flows ({} deleted): {}",
            failures.len(),
            failures.len() + report.deleted as usize,
            report.deleted,
            failures.join("; ")
        );
    }
    Ok(report)
}

/// A NETLINK_NETFILTER socket with a receive timeout.
struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

impl Netlink {
    fn connect() -> Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            bail!("netlink socket failed: {}", std::io::Error::last_os_error());
        }
        // SAFETY: fd is a live, owned netlink socket from here on.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let bound = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bound != 0 {
            bail!("netlink bind failed: {}", std::io::Error::last_os_error());
        }
        let timeout = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        // The timeout is the only thing keeping a stalled dump from
        // hanging the revocation thread forever; if setting it fails,
        // fail loud here instead of blocking indefinitely later.
        let option = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if option != 0 {
            bail!(
                "failed to set netlink receive timeout: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(Self { fd, seq: 0 })
    }

    /// Dump the conntrack table: every entry until DONE.
    fn dump(&mut self) -> Result<Vec<Entry>> {
        self.seq += 1;
        let mut request = Vec::new();
        push_header(
            &mut request,
            ct_type(IPCTNL_MSG_CT_GET),
            NLM_F_REQUEST | NLM_F_DUMP,
            self.seq,
        );
        push_nfgenmsg(&mut request, AF_UNSPEC);
        self.send(&request)?;
        let mut entries = Vec::new();
        let mut buffer = vec![0u8; 262_144];
        loop {
            let received = self.recv(&mut buffer)?;
            if parse_datagram(&buffer[..received], &mut entries)? {
                return Ok(entries);
            }
        }
    }

    /// Destroy one entry by id. ENOENT means it expired mid-pass and
    /// counts as revoked.
    fn destroy(&mut self, entry: &Entry) -> Result<()> {
        self.seq += 1;
        self.send(&destroy_message(entry, self.seq))?;
        let mut buffer = vec![0u8; 4096];
        let received = self.recv(&mut buffer)?;
        let mut at = 0usize;
        while at + header_len() <= received {
            let (length, msg_type) = read_header(&buffer[at..received])?;
            if length < header_len() || at + length > received {
                bail!("truncated netlink reply to conntrack destroy");
            }
            if msg_type == NLMSG_ERROR {
                let code = read_error_code(&buffer[at..at + length])?;
                // ENOENT (2) is raced expiry; EINVAL (22) is an id the
                // kernel already recycled. Both mean the flow is gone.
                if code != 0 && code != -libc::ENOENT && code != -libc::EINVAL {
                    bail!("conntrack destroy failed: netlink error {code}");
                }
                return Ok(());
            }
            at += align(length);
        }
        bail!("conntrack destroy got no ack");
    }

    fn send(&self, bytes: &[u8]) -> Result<()> {
        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                bytes.as_ptr() as *const libc::c_void,
                bytes.len(),
                0,
            )
        };
        if sent != bytes.len() as isize {
            bail!("netlink send failed: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn recv(&self, buffer: &mut [u8]) -> Result<usize> {
        let received = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr() as *mut libc::c_void,
                buffer.len(),
                0,
            )
        };
        if received <= 0 {
            bail!("netlink recv failed: {}", std::io::Error::last_os_error());
        }
        Ok(received as usize)
    }
}

fn ct_type(command: u8) -> u16 {
    (NFNL_SUBSYS_CTNETLINK << 8) | command as u16
}

/// Render one destroy-by-id request. Pure so the golden-bytes test pins
/// the wire format independently of any live table.
fn destroy_message(entry: &Entry, seq: u32) -> Vec<u8> {
    let mut request = Vec::new();
    push_header(
        &mut request,
        ct_type(IPCTNL_MSG_CT_DELETE),
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
    );
    push_nfgenmsg(&mut request, entry.family);
    push_nla_u32(&mut request, CTA_ID, entry.id);
    request
}

/// Walk one dump datagram, appending entries. Returns whether DONE ended
/// the dump. Pure over bytes, so the fixture test drives it directly.
fn parse_datagram(chunk: &[u8], entries: &mut Vec<Entry>) -> Result<bool> {
    let mut at = 0usize;
    while at + header_len() <= chunk.len() {
        let (length, msg_type) = read_header(&chunk[at..])?;
        if length < header_len() || at + length > chunk.len() {
            bail!("truncated netlink message in conntrack dump");
        }
        match msg_type {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = read_error_code(&chunk[at..at + length])?;
                if code != 0 {
                    bail!("conntrack dump failed: netlink error {code}");
                }
            }
            other if other == ct_type(IPCTNL_MSG_CT_NEW) => {
                entries.push(parse_entry(&chunk[at..at + length])?);
            }
            _ => {}
        }
        at += align(length);
    }
    Ok(false)
}

fn header_len() -> usize {
    16
}

fn align(length: usize) -> usize {
    (length + 3) & !3
}

fn push_header(buffer: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    // Length starts zero; the body pushes patch it as they extend.
    buffer.extend_from_slice(&[0u8; 16]);
    buffer[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    buffer[6..8].copy_from_slice(&flags.to_ne_bytes());
    buffer[8..12].copy_from_slice(&seq.to_ne_bytes());
}

fn push_nfgenmsg(buffer: &mut Vec<u8>, family: u8) {
    buffer.extend_from_slice(&[family, 0, 0, 0]);
    fix_message_len(buffer);
}

fn push_nla_u32(buffer: &mut Vec<u8>, attr: u16, value: u32) {
    buffer.extend_from_slice(&8u16.to_ne_bytes());
    buffer.extend_from_slice(&attr.to_ne_bytes());
    buffer.extend_from_slice(&value.to_be_bytes());
    fix_message_len(buffer);
}

/// Patch the message length after appending a body. Buffers always hold
/// exactly one message from offset zero.
fn fix_message_len(buffer: &mut [u8]) {
    let total = buffer.len() as u32;
    buffer[0..4].copy_from_slice(&total.to_ne_bytes());
}

fn read_header(buffer: &[u8]) -> Result<(usize, u16)> {
    let length = u32::from_ne_bytes(buffer[0..4].try_into().expect("sliced")) as usize;
    let msg_type = u16::from_ne_bytes(buffer[4..6].try_into().expect("sliced"));
    Ok((length, msg_type))
}

fn read_error_code(message: &[u8]) -> Result<i32> {
    if message.len() < header_len() + 4 {
        bail!("truncated netlink error");
    }
    Ok(i32::from_ne_bytes(
        message[header_len()..header_len() + 4]
            .try_into()
            .expect("sliced"),
    ))
}

/// Parse one CT_NEW entry: the id plus the original tuple's destination.
/// Unknown attributes skip; anything truncated or misshapen errors —
/// never panics, however hostile the bytes.
fn parse_entry(message: &[u8]) -> Result<Entry> {
    if message.len() < header_len() + 4 {
        bail!("truncated conntrack entry");
    }
    let family = message[header_len()];
    let mut id = None;
    let mut proto = None;
    let mut dst = None;
    let mut at = header_len() + 4;
    while at + 4 <= message.len() {
        let length = u16::from_ne_bytes(message[at..at + 2].try_into().expect("sliced")) as usize;
        let attr = u16::from_ne_bytes(message[at + 2..at + 4].try_into().expect("sliced")) & 0x3fff;
        if length < 4 || at + length > message.len() {
            bail!("truncated conntrack attribute");
        }
        let payload = &message[at + 4..at + length];
        match attr {
            CTA_ID => {
                if payload.len() != 4 {
                    bail!("malformed conntrack id");
                }
                id = Some(u32::from_be_bytes(payload.try_into().expect("sliced")));
            }
            CTA_TUPLE_ORIG => {
                let (tuple_proto, tuple_dst) = parse_tuple(payload)?;
                proto = Some(tuple_proto);
                dst = Some(tuple_dst);
            }
            _ => {}
        }
        at += align(length);
    }
    match (id, proto, dst) {
        (Some(id), Some(proto), Some(dst)) => Ok(Entry {
            id,
            family,
            proto,
            dst,
        }),
        _ => bail!("conntrack entry is missing its id or original tuple"),
    }
}

fn parse_tuple(payload: &[u8]) -> Result<(u8, IpAddr)> {
    let mut proto = None;
    let mut dst = None;
    let mut at = 0usize;
    while at + 4 <= payload.len() {
        let length = u16::from_ne_bytes(payload[at..at + 2].try_into().expect("sliced")) as usize;
        let attr = u16::from_ne_bytes(payload[at + 2..at + 4].try_into().expect("sliced")) & 0x3fff;
        if length < 4 || at + length > payload.len() {
            bail!("truncated conntrack tuple");
        }
        let nested = &payload[at + 4..at + length];
        match attr {
            CTA_TUPLE_IP => dst = Some(parse_tuple_ip(nested)?),
            CTA_TUPLE_PROTO => proto = Some(parse_tuple_proto(nested)?),
            _ => {}
        }
        at += align(length);
    }
    match (proto, dst) {
        (Some(proto), Some(dst)) => Ok((proto, dst)),
        _ => bail!("conntrack tuple is missing its address or protocol"),
    }
}

fn parse_tuple_ip(payload: &[u8]) -> Result<IpAddr> {
    let mut at = 0usize;
    while at + 4 <= payload.len() {
        let length = u16::from_ne_bytes(payload[at..at + 2].try_into().expect("sliced")) as usize;
        let attr = u16::from_ne_bytes(payload[at + 2..at + 4].try_into().expect("sliced")) & 0x3fff;
        if length < 4 || at + length > payload.len() {
            bail!("truncated conntrack address");
        }
        let bytes = &payload[at + 4..at + length];
        match attr {
            CTA_IP_V4_DST if bytes.len() == 4 => {
                return Ok(IpAddr::V4(std::net::Ipv4Addr::new(
                    bytes[0], bytes[1], bytes[2], bytes[3],
                )));
            }
            CTA_IP_V6_DST if bytes.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                return Ok(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
            }
            _ => {}
        }
        at += align(length);
    }
    bail!("conntrack tuple has no destination address")
}

fn parse_tuple_proto(payload: &[u8]) -> Result<u8> {
    let mut at = 0usize;
    while at + 4 <= payload.len() {
        let length = u16::from_ne_bytes(payload[at..at + 2].try_into().expect("sliced")) as usize;
        let attr = u16::from_ne_bytes(payload[at + 2..at + 4].try_into().expect("sliced")) & 0x3fff;
        if length < 4 || at + length > payload.len() {
            bail!("truncated conntrack protocol");
        }
        if attr == CTA_PROTO_NUM && length == 5 {
            return Ok(payload[at + 4]);
        }
        at += align(length);
    }
    bail!("conntrack tuple has no protocol number")
}

#[cfg(test)]
#[path = "../../tests/src/network/revoke.rs"]
mod tests;
