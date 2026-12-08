use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum TemplateCommands {
    Build(TemplateBuildArgs),
    List(TemplateListArgs),
    Show(TemplateShowArgs),
    Instantiate(TemplateInstantiateArgs),
    Remove(TemplateRemoveArgs),
    Export(TemplateExportArgs),
    Import(TemplateImportArgs),
    Fetch(TemplateFetchArgs),
}

#[derive(Args, Debug)]
pub struct TemplateBuildArgs {
    pub sandbox: String,
    pub workspace: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub version: Option<String>,
    #[arg(long, value_name = "PATH")]
    pub file: Option<PathBuf>,
    /// Template variable value as KEY=VALUE; repeatable, file builds only.
    #[arg(long = "param", value_name = "KEY=VALUE")]
    pub params: Vec<String>,
    /// Template scope: project, user, or system.
    #[arg(long, value_name = "SCOPE")]
    pub scope: Option<String>,
}

#[derive(Args, Debug)]
pub struct TemplateListArgs {
    /// Template scope: project, user, or system.
    #[arg(long, value_name = "SCOPE")]
    pub scope: Option<String>,
}

#[derive(Args, Debug)]
pub struct TemplateShowArgs {
    pub name: String,
    #[arg(long, default_value = "1")]
    pub version: String,
    /// Template scope: project, user, or system.
    #[arg(long, value_name = "SCOPE")]
    pub scope: Option<String>,
}

#[derive(Args, Debug)]
pub struct TemplateInstantiateArgs {
    pub sandbox: String,
    pub name: String,
    #[arg(long, default_value = "1")]
    pub version: String,
    #[arg(long = "as")]
    pub new_name: String,
    /// Template scope: project, user, or system.
    #[arg(long, value_name = "SCOPE")]
    pub scope: Option<String>,
}

#[derive(Args, Debug)]
pub struct TemplateRemoveArgs {
    pub name: String,
    #[arg(long, default_value = "1")]
    pub version: String,
    /// Template scope: project, user, or system.
    #[arg(long, value_name = "SCOPE")]
    pub scope: Option<String>,
}

#[derive(Args, Debug)]
pub struct TemplateExportArgs {
    pub name: String,
    #[arg(long, default_value = "1")]
    pub version: String,
    #[arg(long, value_name = "PATH")]
    pub output: PathBuf,
    /// Template scope: project, user, or system.
    #[arg(long, value_name = "SCOPE")]
    pub scope: Option<String>,
}

#[derive(Args, Debug)]
pub struct TemplateImportArgs {
    pub archive: PathBuf,
    /// Template scope: project, user, or system.
    #[arg(long, value_name = "SCOPE")]
    pub scope: Option<String>,
}

#[derive(Args, Debug)]
pub struct TemplateFetchArgs {
    /// Archive URL (https or file).
    #[arg(long, value_name = "URL", conflicts_with = "git")]
    pub url: Option<String>,
    /// Git repository holding a template archive.
    #[arg(long, value_name = "URL", conflicts_with = "url")]
    pub git: Option<String>,
    /// Git branch or tag to check out.
    #[arg(long, value_name = "REV", requires = "git")]
    pub rev: Option<String>,
    /// Archive path inside the repository.
    #[arg(long, value_name = "PATH", requires = "git")]
    pub path: Option<String>,
    /// Required archive digest as `sha256:<hex>`.
    #[arg(long, value_name = "DIGEST")]
    pub digest: Option<String>,
    /// Template scope: project, user, or system.
    #[arg(long, value_name = "SCOPE")]
    pub scope: Option<String>,
}
