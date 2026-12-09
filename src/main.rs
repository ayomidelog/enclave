fn main() {
    enclave::logging::init();
    if let Err(err) = enclave::commands::run() {
        if enclave::commands::is_json() {
            enclave::commands::emit_failure(&err);
        } else {
            tracing::error!("{err:#}");
        }
        std::process::exit(enclave::commands::process_exit_code(&err));
    }
}
