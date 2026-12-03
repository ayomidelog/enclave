use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum SandboxTemplateCommands {
    Build(SandboxTemplateBuildArgs),
    List,
    Remove(SandboxTemplateRemoveArgs),
}

#[derive(Args, Debug)]
pub struct SandboxTemplateBuildArgs {
    pub sandbox: String,
    #[arg(long, value_name = "NAME")]
    pub name: String,
}

#[derive(Args, Debug)]
pub struct SandboxTemplateRemoveArgs {
    pub name: String,
}
