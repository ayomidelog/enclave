use super::*;

/// `GET /v1/network/ca`: the state dir's interception trust bundle
/// (PEM) plus the current root's SHA-256 fingerprint over the DER
/// bytes, so callers can verify out-of-band before trusting. The
/// bundle carries the previous root too during a rotation overlap.
/// Read-only: the daemon ensures the CA at boot, so a missing file
/// is an internal failure, never an implicit creation.
pub(crate) fn ca_show(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    crate::project::validate_shared_project_name(project).map_err(|error| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("invalid 'project': {error:#}"),
        )
    })?;
    let ca_dir = crate::project::project_root(state_dir, project);
    let pem = enclave_ca::trust_bundle(&ca_dir).map_err(|_| {
        ApiError::new(
            ErrorCode::NetworkCaUnavailable,
            format!("no interception CA provisioned for project '{project}'"),
        )
    })?;
    let der = first_pem_cert(&pem)?;
    let digest = Sha256::digest(der.as_ref());
    let mut sha256 = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(sha256, "{byte:02x}").expect("hex push");
    }
    Ok(json!({ "project": project, "certificate_pem": pem, "sha256": sha256 }))
}

/// `GET /v1/network/ca/status`: root details (subject, validity),
/// issuer presence, attached workspaces, and trust coverage notes.
/// Runtimes with private stores report as not covered unless a
/// `trust_adapters` entry applies (none exist yet).
pub(crate) fn ca_status(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    crate::project::validate_shared_project_name(project).map_err(|error| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("invalid 'project': {error:#}"),
        )
    })?;
    let ca_dir = crate::project::project_root(state_dir, project);
    let root_present =
        enclave_ca::ca_cert_path(&ca_dir).is_file() && enclave_ca::ca_key_path(&ca_dir).is_file();
    let mut status = json!({
        "project": project,
        "provisioned": root_present,
        "issuer_present": enclave_ca::issuer_cert_path(&ca_dir).is_file(),
    });
    if root_present {
        let pem = enclave_ca::trust_bundle(&ca_dir).map_err(|_| {
            ApiError::new(
                ErrorCode::NetworkCaUnavailable,
                format!("CA bundle for project '{project}' unreadable"),
            )
        })?;
        let der = first_pem_cert(&pem)?;
        let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref()).map_err(|error| {
            ApiError::new(
                ErrorCode::NetworkCaUnavailable,
                format!("stored CA certificate unreadable: {error}"),
            )
        })?;
        let validity = parsed.validity();
        let not_after = validity.not_after.timestamp();
        let days_left = (not_after - chrono::Utc::now().timestamp()).div_euclid(86_400);
        status["subject"] = json!(parsed
            .subject()
            .iter_common_name()
            .next()
            .and_then(|name| name.as_str().ok())
            .unwrap_or(""));
        status["not_before"] = json!(validity.not_before.timestamp());
        status["not_after"] = json!(not_after);
        status["days_left"] = json!(days_left);
    }
    let attached: Vec<Value> = crate::network::ca::attached_workspaces(state_dir)
        .into_iter()
        .filter(|(_, _, attached)| attached == project)
        .map(|(sandbox, workspace, _)| json!({ "sandbox": sandbox, "workspace": workspace }))
        .collect();
    status["attached"] = Value::Array(attached);
    status["trust"] = json!({
        "system_store_drop_in": true,
        "env_vars": [
            "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
            "GIT_SSL_CAINFO", "PIP_CERT", "CARGO_HTTP_CAINFO", "AWS_CA_BUNDLE", "DENO_CERT",
        ],
        "not_covered": ["java-keystore", "python-certifi"],
    });
    Ok(status)
}

fn first_pem_cert(pem: &str) -> Result<rustls::pki_types::CertificateDer<'static>, ApiError> {
    let mut cursor = std::io::BufReader::new(pem.as_bytes());
    rustls_pemfile::certs(&mut cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("stored CA certificate unreadable: {error}"),
            )
        })?
        .into_iter()
        .next()
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::Internal,
                "stored CA certificate unreadable: empty PEM".to_string(),
            )
        })
}
