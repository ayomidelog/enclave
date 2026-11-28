use anyhow::Result;

use crate::cli::RuntimeCommands;

pub(crate) fn run_runtime_command(command: RuntimeCommands) -> Result<()> {
    crate::runtime::run(command)
}
