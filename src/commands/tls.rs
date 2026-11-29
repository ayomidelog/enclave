//! Client-side TLS flags.

use anyhow::{bail, Result};

use crate::cli::Cli;

pub(crate) fn configure(cli: &Cli) -> Result<()> {
    let present = cli.tls_remote_ca.is_some()
        || cli.tls_remote_cert.is_some()
        || cli.tls_remote_key.is_some()
        || cli.tls_server_name.is_some();
    match (
        &cli.tls_address,
        &cli.tls_remote_ca,
        &cli.tls_remote_cert,
        &cli.tls_remote_key,
    ) {
        (None, None, None, None) if !present => Ok(()),
        (None, _, _, _) => {
            bail!("--tls-ca, --tls-client-cert, and --tls-client-key require --tls-address")
        }
        (Some(_), Some(_), Some(_), Some(_)) => {
            let address = cli.tls_address.as_deref().unwrap_or_default();
            if !address.contains(':') {
                bail!("--tls-address must be HOST:PORT");
            }
            std::env::set_var("ENCLAVE_TLS_ADDRESS", address);
            std::env::set_var(
                "ENCLAVE_TLS_CA",
                cli.tls_remote_ca.as_ref().expect("checked"),
            );
            std::env::set_var(
                "ENCLAVE_TLS_CERT",
                cli.tls_remote_cert.as_ref().expect("checked"),
            );
            std::env::set_var(
                "ENCLAVE_TLS_KEY",
                cli.tls_remote_key.as_ref().expect("checked"),
            );
            match cli.tls_server_name.as_deref() {
                Some(name) => std::env::set_var("ENCLAVE_TLS_SERVER_NAME", name),
                None => std::env::remove_var("ENCLAVE_TLS_SERVER_NAME"),
            }
            Ok(())
        }
        (Some(_), _, _, _) => {
            bail!("--tls-address requires --tls-ca, --tls-client-cert, and --tls-client-key")
        }
    }
}
