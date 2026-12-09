//! `enclave-netd`: workspace DNS enforcement and egress proxy.
//!
//! Thin argument parsing over [`enclave_netd::run`]. Lives in the root
//! package so releases, installs, and integration tests resolve it next to
//! the `enclave` binary.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::Parser;

#[derive(Debug, Parser)]
#[command(name = "enclave-netd", version)]
struct Args {
    /// Address to serve DNS on (UDP and TCP port 53).
    #[arg(long, default_value = "10.200.0.2:53")]
    listen: SocketAddr,
    /// Upstream resolvers, tried in order. Repeat for failover.
    #[arg(long, required = true)]
    upstream: Vec<SocketAddr>,
    /// Control socket path the daemon connects to.
    #[arg(long)]
    control: PathBuf,
    /// Daemon state directory (the interception CA lives under it).
    /// Defaults to the control socket's parent.
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let state_dir = args.state_dir.clone().unwrap_or_else(|| {
        args.control
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    });
    enclave_netd::run::run(args.listen, args.upstream, &args.control, &state_dir)
}
