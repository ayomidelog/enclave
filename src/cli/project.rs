use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum ProjectCommands {
    Create(ProjectNameArgs),
    List,
    Show(ProjectNameArgs),
    Start(ProjectNameArgs),
    Shutdown(ProjectNameArgs),
    Destroy(ProjectNameArgs),
}

#[derive(Args, Debug)]
pub struct ProjectNameArgs {
    pub name: String,
}
