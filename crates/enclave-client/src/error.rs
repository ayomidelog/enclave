use std::io;
use std::path::PathBuf;

use enclave_protocol::ApiError;

#[derive(Debug)]
pub enum ClientError {
    SocketMissing(PathBuf),
    ConnectionFailed {
        socket_path: PathBuf,
        source: io::Error,
    },
    Io {
        context: &'static str,
        source: io::Error,
    },
    Protocol(String),
    Api(ApiError),
    Ssh {
        destination: String,
        message: String,
    },
}

impl ClientError {
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Self::SocketMissing(_) | Self::ConnectionFailed { .. })
    }

    pub fn code(&self) -> Option<enclave_protocol::ErrorCode> {
        match self {
            Self::Api(error) => Some(error.code),
            _ => None,
        }
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SocketMissing(path) => write!(
                formatter,
                "daemon socket not found at {}. Start daemon with `enclave daemon start`.",
                path.display()
            ),
            Self::ConnectionFailed {
                socket_path,
                source,
            } if source.kind() == io::ErrorKind::ConnectionRefused => write!(
                formatter,
                "daemon socket {} has nothing listening on it, so a previous daemon exited without cleaning up. Start daemon with `enclave daemon start`.",
                socket_path.display()
            ),
            Self::ConnectionFailed { socket_path, .. } => {
                write!(formatter, "failed to connect to daemon at {}", socket_path.display())
            }
            Self::Io { context, source } => write!(formatter, "{context}: {source}"),
            Self::Protocol(message) => formatter.write_str(message),
            Self::Api(error) => write!(formatter, "{} ({})", error.message, error.code),
            Self::Ssh {
                destination,
                message,
            } => {
                if destination.is_empty() {
                    write!(formatter, "SSH tunnel failed: {message}")
                } else {
                    write!(formatter, "SSH tunnel to {destination} failed: {message}")
                }
            }
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ConnectionFailed { source, .. } | Self::Io { source, .. } => Some(source),
            Self::Api(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(source: io::Error) -> Self {
        Self::Io {
            context: "socket I/O failed",
            source,
        }
    }
}
