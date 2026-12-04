//! `enclave-netd`: monitor-only DNS forwarder (N0 skeleton).
//!
//! Thin argument parsing over [`enclave_netd::run`]. Lives in the root
//! package so releases, installs, and integration tests resolve it next to
//! the `enclave` binary.

use std::net::SocketAddr;
use std::path::PathBuf;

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
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    enclave_netd::run::run(args.listen, args.upstream, &args.control)
}
