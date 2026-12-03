use std::path::PathBuf;

use clap::Args;

#[derive(Args, Debug)]
pub struct DevArgs {
    #[arg(long, value_name = "PATH")]
    pub file: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    pub templates_dir: Option<PathBuf>,
    #[arg(long)]
    pub no_follow: bool,
}
