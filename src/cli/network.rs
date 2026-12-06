use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum NetworkCommands {
    /// Validate a network policy file without applying it.
    Validate(NetworkValidateArgs),
    /// Explain the decision a policy file makes for one request.
    Explain(NetworkExplainArgs),
    /// Opt a workspace into (or out of) monitor DNS.
    Monitor(NetworkMonitorArgs),
    /// Show decision log entries newest-first.
    Log(NetworkLogArgs),
    /// Show aggregate decision counts and top destinations.
    Summary(NetworkSummaryArgs),
    /// Show live forwarder counters from the running netd.
    Stats,
    /// Show a workspace's network policy.
    Show(NetworkShowArgs),
    /// Replace a workspace's network policy from a preset or file.
    Set(NetworkSetArgs),
    /// Allow domains or URLs on a workspace.
    Allow(NetworkAllowArgs),
    /// Deny domains or URLs on a workspace.
    Deny(NetworkDenyArgs),
    /// Remove a rule from a workspace's policy.
    Rule {
        #[command(subcommand)]
        command: NetworkRuleCommand,
    },
    /// Switch a workspace's policy mode.
    Mode(NetworkModeArgs),
    /// Show preset drift for a workspace's policy.
    Drift(NetworkDriftArgs),
    /// List or show the shipping policy presets.
    Preset {
        #[command(subcommand)]
        command: NetworkPresetCommand,
    },
    /// Manage domain/IP block and allow lists.
    Lists {
        #[command(subcommand)]
        command: NetworkListsCommand,
    },
    /// Show what a workspace talks to, or generate candidates from it.
    Learn {
        #[command(subcommand)]
        command: NetworkLearnCommand,
    },
    /// Manage named list profiles.
    Profiles {
        #[command(subcommand)]
        command: NetworkProfilesCommand,
    },
    /// Show the interception CA certificate for trust provisioning.
    Ca {
        #[command(subcommand)]
        command: NetworkCaCommand,
    },
    /// Manage governance layers above workspace documents.
    Layers {
        #[command(subcommand)]
        command: NetworkLayersCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum NetworkLayersCommand {
    /// Show, replace, or clear the system layer.
    System {
        #[command(subcommand)]
        command: NetworkSystemLayerCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum NetworkSystemLayerCommand {
    /// Show the stored system layer.
    Show,
    /// Replace the system layer from a JSON file.
    Set(NetworkSystemLayerSetArgs),
    /// Clear the system layer (workspaces fall back to their own documents).
    Clear,
}

#[derive(Args, Debug)]
pub struct NetworkSystemLayerSetArgs {
    #[arg(long, value_name = "PATH")]
    pub file: std::path::PathBuf,
}

#[derive(Subcommand, Debug)]
pub enum NetworkCaCommand {
    /// Print the CA certificate (PEM) and its SHA-256 fingerprint.
    Show,
}

#[derive(Subcommand, Debug)]
pub enum NetworkRuleCommand {
    /// Remove the rule with this id from a workspace's policy.
    Remove(NetworkRuleRemoveArgs),
}

#[derive(Subcommand, Debug)]
pub enum NetworkPresetCommand {
    /// List the shipping presets.
    List,
    /// Show one preset's contents.
    Show(NetworkPresetShowArgs),
}

#[derive(Subcommand, Debug)]
pub enum NetworkListsCommand {
    /// List every list with version counts and channels.
    Catalog,
    /// Show one list's versions, channels, and feed state.
    Show(NetworkListsShowArgs),
    /// Create a list from text or a file, with an optional feed.
    Create(NetworkListsCreateArgs),
    /// Compile a new full-text version of a list.
    Update(NetworkListsUpdateArgs),
    /// Incrementally add or remove entries as a new version.
    Entries(NetworkListsEntriesArgs),
    /// Point a channel at a version (consumers re-push at once).
    Channel(NetworkListsChannelArgs),
    /// Refresh one feed-backed list, or every due feed.
    Refresh(NetworkListsRefreshArgs),
    /// Delete a list, or one version of it.
    Delete(NetworkListsDeleteArgs),
}

#[derive(Args, Debug)]
pub struct NetworkValidateArgs {
    #[arg(long, value_name = "PATH")]
    pub file: std::path::PathBuf,
}

#[derive(Args, Debug)]
pub struct NetworkExplainArgs {
    #[arg(long, value_name = "PATH")]
    pub file: std::path::PathBuf,
    /// A domain name or a full URL to evaluate.
    pub target: String,
    #[arg(long)]
    pub method: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub ip: Option<std::net::IpAddr>,
    #[arg(long, value_parser = ["t1", "t2", "t3", "t4"])]
    pub tier: Option<String>,
}

#[derive(Args, Debug)]
pub struct NetworkMonitorArgs {
    pub sandbox: String,
    pub workspace: String,
    /// Enable or disable monitor DNS for the workspace.
    #[arg(value_parser = ["on", "off"])]
    pub state: String,
}

#[derive(Args, Debug)]
pub struct NetworkLogArgs {
    /// Only entries attributed to this workspace.
    pub workspace: Option<String>,
    #[arg(long)]
    pub sandbox: Option<String>,
    #[arg(long, value_parser = ["allow", "deny", "would_deny"])]
    pub verdict: Option<String>,
    /// Exact name or `*.suffix` pattern.
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub since_seq: Option<u64>,
    #[arg(long)]
    pub limit: Option<u64>,
}

#[derive(Args, Debug)]
pub struct NetworkSummaryArgs {
    /// Only entries attributed to this workspace.
    pub workspace: Option<String>,
    #[arg(long)]
    pub sandbox: Option<String>,
    /// How many top destinations to show.
    #[arg(long)]
    pub top: Option<u64>,
}

#[derive(Args, Debug)]
pub struct NetworkShowArgs {
    pub sandbox: String,
    pub workspace: String,
    /// Include the compiled effective policy (default and per-rule tiers).
    #[arg(long)]
    pub effective: bool,
    /// Include the compile report (diagnostics and digest).
    #[arg(long)]
    pub report: bool,
}

#[derive(Args, Debug)]
pub struct NetworkSetArgs {
    pub sandbox: String,
    pub workspace: String,
    /// Set the workspace policy from a shipping preset.
    #[arg(long, required_unless_present = "file", conflicts_with = "file")]
    pub preset: Option<String>,
    /// Set the workspace policy from a TOML or JSON policy file.
    #[arg(long, value_name = "PATH", required_unless_present = "preset")]
    pub file: Option<std::path::PathBuf>,
}

#[derive(Args, Debug)]
pub struct NetworkAllowArgs {
    pub sandbox: String,
    pub workspace: String,
    /// Domains to allow (at least one of domains or --url is required).
    pub domains: Vec<String>,
    /// URL patterns to allow (repeatable).
    #[arg(long)]
    pub url: Vec<String>,
    /// Destination ports (repeatable).
    #[arg(long)]
    pub port: Vec<u16>,
    /// Transport protocol.
    #[arg(long, value_parser = ["tcp", "udp", "icmp"])]
    pub protocol: Option<String>,
    /// HTTP methods (repeatable; only with --url).
    #[arg(long)]
    pub method: Vec<String>,
    /// Comment recorded on the rule.
    #[arg(long)]
    pub comment: Option<String>,
    /// Rule id (generated when omitted).
    #[arg(long)]
    pub id: Option<String>,
    /// Temporary allowance, e.g. 15m.
    #[arg(long = "for")]
    pub for_: Option<String>,
}

#[derive(Args, Debug)]
pub struct NetworkDenyArgs {
    pub sandbox: String,
    pub workspace: String,
    /// Domains to deny (at least one of domains or --url is required).
    pub domains: Vec<String>,
    /// URL patterns to deny (repeatable).
    #[arg(long)]
    pub url: Vec<String>,
    /// Destination ports (repeatable).
    #[arg(long)]
    pub port: Vec<u16>,
    /// Transport protocol.
    #[arg(long, value_parser = ["tcp", "udp", "icmp"])]
    pub protocol: Option<String>,
    /// HTTP methods (repeatable; only with --url).
    #[arg(long)]
    pub method: Vec<String>,
    /// Comment recorded on the rule.
    #[arg(long)]
    pub comment: Option<String>,
    /// Rule id (generated when omitted).
    #[arg(long)]
    pub id: Option<String>,
}

#[derive(Args, Debug)]
pub struct NetworkRuleRemoveArgs {
    pub sandbox: String,
    pub workspace: String,
    pub id: String,
}

#[derive(Args, Debug)]
pub struct NetworkModeArgs {
    pub sandbox: String,
    pub workspace: String,
    #[arg(value_parser = ["enforce", "monitor", "learn"])]
    pub mode: String,
}

#[derive(Args, Debug)]
pub struct NetworkDriftArgs {
    pub sandbox: String,
    pub workspace: String,
}

#[derive(Args, Debug)]
pub struct NetworkPresetShowArgs {
    pub name: String,
}

#[derive(Args, Debug)]
pub struct NetworkListsShowArgs {
    pub name: String,
}

#[derive(Args, Debug)]
pub struct NetworkListsCreateArgs {
    pub name: String,
    /// List format.
    #[arg(long, value_parser = ["plain", "hosts", "wildcard", "adblock", "rpz", "url", "cidr", "json"], default_value = "plain")]
    pub format: String,
    /// Read the list text from a file.
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present = "text",
        conflicts_with = "text"
    )]
    pub file: Option<std::path::PathBuf>,
    /// List text inline.
    #[arg(long, required_unless_present = "file")]
    pub text: Option<String>,
    /// Reject the whole version when any line fails to parse.
    #[arg(long)]
    pub strict: bool,
    /// Feed URL to refresh from (https, or http for loopback only).
    #[arg(long, value_name = "URL")]
    pub feed_url: Option<String>,
    /// Feed format.
    #[arg(long, value_parser = ["plain", "hosts", "wildcard", "adblock", "rpz", "url", "cidr", "json"], default_value = "plain")]
    pub feed_format: String,
    /// Channel accepted feed versions move.
    #[arg(long, default_value = "stable")]
    pub feed_channel: String,
    /// Seconds between feed refresh checks.
    #[arg(long, default_value_t = 86400)]
    pub feed_refresh: u64,
    /// Trusted minisign key for feed signatures.
    #[arg(long)]
    pub feed_key: Option<String>,
    /// Pinned sha256 hex the feed body must match.
    #[arg(long)]
    pub feed_digest: Option<String>,
}

#[derive(Args, Debug)]
pub struct NetworkListsUpdateArgs {
    pub name: String,
    /// List format.
    #[arg(long, value_parser = ["plain", "hosts", "wildcard", "adblock", "rpz", "url", "cidr", "json"], default_value = "plain")]
    pub format: String,
    /// Read the list text from a file.
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present = "text",
        conflicts_with = "text"
    )]
    pub file: Option<std::path::PathBuf>,
    /// List text inline.
    #[arg(long, required_unless_present = "file")]
    pub text: Option<String>,
    /// Reject the whole version when any line fails to parse.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Args, Debug)]
pub struct NetworkListsEntriesArgs {
    pub name: String,
    /// Entry lines to add (repeatable).
    #[arg(long)]
    pub add: Vec<String>,
    /// Entry lines to remove (repeatable, exact match).
    #[arg(long)]
    pub remove: Vec<String>,
    /// Reject the whole version when any line fails to parse.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Args, Debug)]
pub struct NetworkListsChannelArgs {
    pub name: String,
    pub channel: String,
    pub version: String,
}

#[derive(Args, Debug)]
pub struct NetworkListsRefreshArgs {
    /// Refresh only this list (default: every due feed).
    pub name: Option<String>,
}

#[derive(Args, Debug)]
pub struct NetworkListsDeleteArgs {
    pub name: String,
    /// Delete only this version (default: the whole list).
    #[arg(long)]
    pub version: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum NetworkLearnCommand {
    /// Show one workspace's observed names with verdicts and ports.
    Show(NetworkLearnShowArgs),
    /// Generate candidate names, list text, and allow rules.
    Generate(NetworkLearnGenerateArgs),
}

#[derive(Args, Debug)]
pub struct NetworkLearnShowArgs {
    pub sandbox: String,
    pub workspace: String,
    /// How many top names to show.
    #[arg(long)]
    pub top: Option<u64>,
    /// How many recent records to aggregate.
    #[arg(long)]
    pub limit: Option<u64>,
}

#[derive(Subcommand, Debug)]
pub enum NetworkProfilesCommand {
    /// List every profile with its list count.
    Catalog,
    /// Show one profile's lists.
    Show(NetworkProfilesShowArgs),
    /// Create or replace a profile from a JSON document.
    Set(NetworkProfilesSetArgs),
    /// Delete a profile.
    Delete(NetworkProfilesDeleteArgs),
}

#[derive(Args, Debug)]
pub struct NetworkProfilesShowArgs {
    pub name: String,
}

#[derive(Args, Debug)]
pub struct NetworkProfilesSetArgs {
    pub name: String,
    /// Read the JSON document from a file.
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present = "text",
        conflicts_with = "text"
    )]
    pub file: Option<std::path::PathBuf>,
    /// JSON document inline (`{"description": ..., "lists": [...]}`).
    #[arg(long, required_unless_present = "file")]
    pub text: Option<String>,
}

#[derive(Args, Debug)]
pub struct NetworkProfilesDeleteArgs {
    pub name: String,
}

#[derive(Args, Debug)]
pub struct NetworkLearnGenerateArgs {
    pub sandbox: String,
    pub workspace: String,
    /// Only names with this verdict count.
    #[arg(long, value_parser = ["any", "allow", "deny", "would_deny"])]
    pub verdict: Option<String>,
    /// Only names with at least this many matching hits count.
    #[arg(long)]
    pub min_hits: Option<u64>,
    /// How many top names to generate.
    #[arg(long)]
    pub top: Option<u64>,
    /// How many recent records to aggregate.
    #[arg(long)]
    pub limit: Option<u64>,
    /// Derivation width: one rule per host, one `**.domain` per
    /// registrable domain, or path-prefix URL rules from
    /// intercepted requests.
    #[arg(long, value_parser = ["host", "registrable-domain", "url-prefix"])]
    pub granularity: Option<String>,
    /// Collapse sibling subdomains into `*.parent` once this many
    /// siblings qualify (host granularity only).
    #[arg(long)]
    pub merge: Option<u64>,
    /// Lists whose matches never generate (`name` or `name@ref`,
    /// comma-separated); matches are reported, not ruled.
    #[arg(long)]
    pub exclude_list: Option<String>,
    /// Write a reviewable TOML policy fragment instead of printing.
    #[arg(long, value_name = "PATH")]
    pub output: Option<std::path::PathBuf>,
    /// Print only the plain list text (pipeable into lists create).
    #[arg(long)]
    pub text: bool,
}
