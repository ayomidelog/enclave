//! Client-side TLS flags.

use anyhow::{bail, Context, Result};

use crate::cli::Cli;

pub(crate) fn configure(cli: &Cli) -> Result<()> {
    let present = cli.tls_remote_ca.is_some()
        || cli.tls_remote_cert.is_some()
        || cli.tls_remote_key.is_some()
        || cli.tls_server_name.is_some()
        || cli.tls_token_file.is_some();
    match (
        &cli.tls_address,
        &cli.tls_remote_ca,
        &cli.tls_remote_cert,
        &cli.tls_remote_key,
        &cli.tls_token_file,
    ) {
        (None, None, None, None, None) if !present => Ok(()),
        (None, _, _, _, _) => {
            bail!("TLS flags require --tls-address")
        }
        (Some(_), None, _, _, _) => {
            bail!("--tls-address requires --tls-ca")
        }
        (Some(_), Some(_), cert, key, token) => {
            let address = cli.tls_address.as_deref().unwrap_or_default();
            if !address.contains(':') {
                bail!("--tls-address must be HOST:PORT");
            }
            std::env::set_var("ENCLAVE_TLS_ADDRESS", address);
            std::env::set_var(
                "ENCLAVE_TLS_CA",
                cli.tls_remote_ca.as_ref().expect("checked"),
            );
            match (cert, key, token) {
                (Some(_), Some(_), _) => {
                    std::env::set_var(
                        "ENCLAVE_TLS_CERT",
                        cli.tls_remote_cert.as_ref().expect("checked"),
                    );
                    std::env::set_var(
                        "ENCLAVE_TLS_KEY",
                        cli.tls_remote_key.as_ref().expect("checked"),
                    );
                }
                (None, None, _) => {}
                _ => {
                    bail!("--tls-client-cert and --tls-client-key come as a pair")
                }
            }
            if let Some(path) = token {
                let value = std::fs::read_to_string(path)
                    .with_context(|| format!("failed to read {}", path.display()))?;
                let value = value.trim().to_string();
                if value.is_empty() {
                    bail!("token file {} is empty", path.display());
                }
                std::env::set_var("ENCLAVE_TOKEN", value);
            }
            if cert.is_none() && key.is_none() && token.is_none() {
                bail!(
                    "--tls-address requires a client identity: \
                     --tls-client-cert with --tls-client-key, or --tls-token-file"
                );
            }
            match cli.tls_server_name.as_deref() {
                Some(name) => std::env::set_var("ENCLAVE_TLS_SERVER_NAME", name),
                None => std::env::remove_var("ENCLAVE_TLS_SERVER_NAME"),
            }
            Ok(())
        }
    }
}
