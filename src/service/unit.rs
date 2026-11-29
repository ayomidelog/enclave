use std::path::PathBuf;

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct UnitConfig {
    pub binary: PathBuf,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub socket_group: Option<String>,
}

pub fn render_unit(config: &UnitConfig) -> String {
    format!(
        "[Unit]\n\
Description=Enclave workspace isolation daemon\n\
Documentation=https://github.com/ayomidelog/enclave\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=notify\n\
ExecStart={} --socket {} daemon run --state-dir {}{}\n\
Restart=on-failure\n\
RestartSec=2s\n\
Delegate=yes\n\
KillMode=mixed\n\
TimeoutStopSec=120\n\
RuntimeDirectory=enclave\n\
RuntimeDirectoryMode=0755\n\
StateDirectory=enclave\n\
StateDirectoryMode=0700\n\
LimitNOFILE=1048576\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        config.binary.display(),
        config.socket.display(),
        config.state_dir.display(),
        config
            .socket_group
            .as_ref()
            .map(|group| format!(" --socket-group {group}"))
            .unwrap_or_default()
    )
}

pub const SYSTEM_UNIT_PATH: &str = "/etc/systemd/system/enclave.service";
