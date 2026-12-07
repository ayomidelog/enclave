use super::*;

pub(crate) fn read_certs(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>> {
    let reader = BufReader::new(
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?,
    );
    CertificateDer::pem_reader_iter(reader)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("failed to read certificates from {}", path.display()))
}

pub(crate) fn read_key(path: &PathBuf) -> Result<PrivateKeyDer<'static>> {
    let reader = BufReader::new(
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?,
    );
    PrivateKeyDer::from_pem_reader(reader)
        .with_context(|| format!("failed to read private key from {}", path.display()))
}

pub(crate) fn common_name(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    let name = parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|name| name.as_str().ok())
        .map(str::to_string);
    name
}
