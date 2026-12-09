use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum LeaseCommands {
    /// List live leases visible to the current project.
    List,
    /// Release one lease and apply its on_release policy.
    Revoke(LeaseIdArgs),
}

#[derive(Args, Debug)]
pub struct LeaseIdArgs {
    pub lease_id: String,
}
