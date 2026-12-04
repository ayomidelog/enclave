use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum NetworkCommands {
    /// Validate a network policy file without applying it.
    Validate(NetworkValidateArgs),
    /// Explain the decision a policy file makes for one request.
    Explain(NetworkExplainArgs),
}

#[derive(Args, Debug)]
pub struct NetworkValidateArgs {
    #[arg(long, value_name = "PATH")]
    pub file: std::path::PathBuf,
}

#[derive(Args, Debug)]
pub struct NetworkExplainArgs {
    #[arg(long, value_name = "PATH")]
    pub file: std::path::PathBuf,
    /// A domain name or a full URL to evaluate.
    pub target: String,
    #[arg(long)]
    pub method: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub ip: Option<std::net::IpAddr>,
    #[arg(long, value_parser = ["t1", "t2", "t3", "t4"])]
    pub tier: Option<String>,
}
