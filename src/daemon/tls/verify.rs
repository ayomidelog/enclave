use super::*;

/// The verifier for a token-only listener: it never asks for a client
/// certificate, so peers authenticate per request with a bearer token. The
/// refusal arms are unreachable in TLS 1.3, where a client can only send a
/// certificate it was asked for, but they fail closed if that ever changes.
#[derive(Debug)]
pub(crate) struct TokenOnlyVerifier;

impl ClientCertVerifier for TokenOnlyVerifier {
    fn offer_client_auth(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Vec::new()
    }
}

pub(crate) enum TlsIdentity {
    Authenticated { uid: u32, subject: String },
    Rejected { status: u16, message: String },
}

impl TlsIdentity {
    pub(crate) fn authenticated(uid: u32, subject: String) -> Self {
        Self::Authenticated { uid, subject }
    }

    pub(crate) fn rejected(status: u16, message: impl Into<String>) -> Self {
        Self::Rejected {
            status,
            message: message.into(),
        }
    }
}

pub(crate) fn bearer_token(head: &str) -> Option<String> {
    head_header(head, "authorization").and_then(|value| {
        value
            .strip_prefix("Bearer ")
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty())
    })
}

pub(crate) fn head_header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

/// Stamp the peer address and presented identity onto the bridged request.
///
/// The workers attribute audit entries from these headers, so a remote call
/// carries where it came from and what authenticated it.
pub(crate) fn inject_attribution(head: &[u8], peer: &str, subject: &str) -> Option<Vec<u8>> {
    let mut stamped = head.to_vec();
    // Insert before the header terminator, whichever line ending it uses,
    // so the attribution is parsed as headers rather than body. No
    // terminator means a malformed head: refuse it rather than splicing
    // headers into what the bridge would parse as body.
    let at = stamped
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 2)
        .or_else(|| {
            stamped
                .windows(2)
                .position(|window| window == b"\n\n")
                .map(|at| at + 1)
        })?;
    // Peer/subject are spliced as header lines: strip CR/LF/control bytes
    // from the certificate CN so it cannot inject forged headers.
    let clean = |value: &str| -> String {
        value
            .chars()
            .map(|ch| if ch.is_control() { '?' } else { ch })
            .collect()
    };
    let extra = format!(
        "Enclave-Remote-Addr: {}\r\nEnclave-Remote-Subject: {}\r\n",
        clean(peer),
        clean(subject)
    );
    stamped.splice(at..at, extra.bytes());
    Some(stamped)
}
