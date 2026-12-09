use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(name = "enclave-testd", about = "Scriptable mock Enclave daemon")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Serve a JSON scenario on a Unix socket.
    Serve {
        #[arg(long)]
        socket: std::path::PathBuf,
        #[arg(long)]
        scenario: std::path::PathBuf,
    },
    /// Record SDK traffic between a socket and a real daemon.
    Record {
        #[arg(long)]
        listen: std::path::PathBuf,
        #[arg(long)]
        upstream: std::path::PathBuf,
        #[arg(long)]
        trace: std::path::PathBuf,
    },
    /// Replay a recorded trace offline.
    Replay {
        #[arg(long)]
        listen: std::path::PathBuf,
        #[arg(long)]
        trace: std::path::PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    match args.command {
        Command::Serve { socket, scenario } => {
            let scenario = enclave_testd::Scenario::load(&scenario)?;
            enclave_testd::serve(&socket, scenario)
        }
        Command::Record {
            listen,
            upstream,
            trace,
        } => enclave_testd::record(&listen, &upstream, &trace),
        Command::Replay { listen, trace } => enclave_testd::replay(&listen, &trace),
    }
}
