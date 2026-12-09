//! The command line for token management.
//!
//! A token value is never an argument. It is read from standard input, which
//! keeps it out of the shell history and out of the process list, so no flag here
//! accepts one.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::common::{parse_token_name, parse_user_id_arg};
use super::default_state_dir_arg;

/// Bearer tokens for remote control access, minted locally and validated by
/// the daemon on the TLS listener.
#[derive(Subcommand, Debug)]
pub enum AuthTokenCommands {
    Create(RemoteTokenCreateArgs),
    List(RemoteTokenListArgs),
    Revoke(RemoteTokenRevokeArgs),
}

#[derive(Args, Debug)]
pub struct RemoteTokenCreateArgs {
    #[command(flatten)]
    pub state: AuthStateArgs,
    /// The uid the token authenticates. Non-root callers may only mint for
    /// themselves.
    #[arg(long, value_name = "USER_ID")]
    pub user: u32,
    /// A short label shown when listing.
    #[arg(long, value_name = "NAME", default_value = "remote")]
    pub name: String,
    /// Bind the token to one project; without it the token reaches every
    /// project its uid belongs to.
    #[arg(long, value_name = "PROJECT")]
    pub project: Option<String>,
    /// Seconds until the token expires; without it the token never expires.
    #[arg(long, value_name = "SECONDS")]
    pub ttl_secs: Option<u64>,
}

#[derive(Args, Debug)]
pub struct RemoteTokenListArgs {
    #[command(flatten)]
    pub state: AuthStateArgs,
    /// List this uid's tokens. Non-root callers may only list their own.
    #[arg(long, value_name = "USER_ID")]
    pub user: u32,
}

#[derive(Args, Debug)]
pub struct RemoteTokenRevokeArgs {
    #[command(flatten)]
    pub state: AuthStateArgs,
    /// Revoke one of this uid's tokens. Non-root callers may only revoke
    /// their own.
    #[arg(long, value_name = "USER_ID")]
    pub user: u32,
    /// The token id from `auth token list`.
    #[arg(value_name = "ID")]
    pub id: String,
}

/// Which state directory a token command reads and writes.
///
/// The commands act on a state directory rather than on a running daemon, so
/// the directory has to be nameable: a host with a non-default one, and a test
/// that must not touch the real one, both need to say which.
#[derive(Args, Debug)]
pub struct AuthStateArgs {
    #[arg(long, value_name = "PATH", default_value_os_t = default_state_dir_arg())]
    pub state_dir: PathBuf,
}

/// `auth rewrap` acts on every namespace, so it takes only the state dir.
#[derive(Args, Debug)]
pub struct RewrapArgs {
    #[command(flatten)]
    pub state: AuthStateArgs,
}

/// Login and logout name a stored token positionally, and optionally a namespace.
#[derive(Args, Debug)]
#[command(about = "Store a token interactively, or remove one")]
pub struct AuthTokenArgs {
    #[command(flatten)]
    pub state: AuthStateArgs,
    /// The provider name, or the slot an environment token reads from.
    #[arg(value_name = "NAME", value_parser = parse_token_name)]
    pub name: String,
    /// Read and write this user's auth namespace instead of the shared one.
    #[arg(long, value_name = "USER_ID", value_parser = parse_user_id_arg)]
    pub user: Option<String>,
}

/// `--provider` and `--user` are validated by the command rather than by the
/// argument parser so that an unusable value reports the documented exit code
/// instead of the parser's generic usage status.
#[derive(Args, Debug)]
#[command(
    about = "Store a token non-interactively, reading the value from stdin",
    after_help = "\
The token is read from standard input, never from an argument, so it does not \
appear in the shell history or in the process list:

  printf '%s' \"$TOKEN\" | enclave auth store --user alice --provider github

Exit codes: 0 stored, 5 a token is already stored, 2 invalid provider or user, \
1 I/O error."
)]
pub struct AuthStoreArgs {
    #[command(flatten)]
    pub state: AuthStateArgs,
    /// The auth namespace to store into.
    #[arg(long, value_name = "USER_ID")]
    pub user: String,
    /// The provider name, or the slot an environment token reads from.
    ///
    /// A value starting with `-` is taken as the name rather than refused by the
    /// parser, so that the name's own check is what reports it. The documented
    /// outcome for an unusable name is the command's status, and a usage error
    /// from the parser would replace it with a status that says nothing about
    /// the rule the name broke.
    #[arg(long, value_name = "NAME", allow_hyphen_values = true)]
    pub provider: String,
    /// Replace a token that is already stored.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug)]
#[command(about = "List stored tokens by provider and date, never by value")]
pub struct AuthListArgs {
    #[command(flatten)]
    pub state: AuthStateArgs,
    /// List this user's namespace instead of the shared one.
    #[arg(long, value_name = "USER_ID", value_parser = parse_user_id_arg)]
    pub user: Option<String>,
}
