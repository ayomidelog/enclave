//! TLS for the control API, with client certificates or bearer tokens.
//!
//! The listener terminates TLS 1.3 and bridges the decrypted connection to
//! the existing Unix-socket request path. A peer that offers a client
//! certificate verified against the configured CA is mapped by common name
//! to a UID; a peer that offers none authenticates per request with a
//! bearer token minted by `auth token create`. Project roles and the policy
//! engine then apply to that UID exactly as they do for a local caller.
//!
//! After authentication the relay is byte-transparent in both directions,
//! so ordinary requests, frame streams, events, and connection-bound leases
//! behave as they do on the Unix socket. The peer address and the identity
//! it presented travel to the workers as request headers so audit entries
//! attribute remote calls.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore,
    ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};

use super::workers::RequestWorkerPool;

mod bridge;
mod listener;
mod pem;
mod relay;
mod verify;

pub(super) use bridge::{drain_plaintext, flush_tls, read_head, write_plaintext, write_socket};
pub(super) use listener::TlsListener;
pub(super) use pem::{common_name, read_certs, read_key};
pub(super) use relay::{relay, write_http_error};
pub(super) use verify::{
    bearer_token, head_header, inject_attribution, TlsIdentity, TokenOnlyVerifier,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const RELAY_BUFFER_LIMIT: usize = 256 * 1024;
const RELAY_POLL_MS: i32 = 1_000;
const RELAY_CLOSE_LINGER: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub bind: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Without a client CA the listener is token-only: no peer certificate
    /// can verify, so every connection authenticates with a bearer token.
    pub client_ca: Option<PathBuf>,
    pub principals: BTreeMap<String, u32>,
}

#[cfg(test)]
mod tests;
