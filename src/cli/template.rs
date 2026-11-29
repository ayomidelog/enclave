use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum TemplateCommands {
    Build(TemplateBuildArgs),
    List,
    Show(TemplateShowArgs),
    Instantiate(TemplateInstantiateArgs),
    Remove(TemplateRemoveArgs),
}

#[derive(Args, Debug)]
pub struct TemplateBuildArgs {
    pub sandbox: String,
    pub workspace: String,
    #[arg(long)]
    pub name: String,
    #[arg(long, default_value = "1")]
    pub version: String,
}

#[derive(Args, Debug)]
pub struct TemplateShowArgs {
    pub name: String,
    #[arg(long, default_value = "1")]
    pub version: String,
}

#[derive(Args, Debug)]
pub struct TemplateInstantiateArgs {
    pub sandbox: String,
    pub name: String,
    #[arg(long, default_value = "1")]
    pub version: String,
    #[arg(long = "as")]
    pub new_name: String,
}

#[derive(Args, Debug)]
pub struct TemplateRemoveArgs {
    pub name: String,
    #[arg(long, default_value = "1")]
    pub version: String,
}
