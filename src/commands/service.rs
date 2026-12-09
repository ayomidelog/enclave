use anyhow::Result;

use crate::cli::ServiceCommands;

pub(crate) fn run_service_command(command: ServiceCommands) -> Result<()> {
    crate::service::run(command)
}
