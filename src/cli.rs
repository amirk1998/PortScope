use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::check::BindAddress;
use crate::filter::EntryFilter;
use crate::model::{AddressFamily, PortRange, Protocol};

pub const DEFAULT_FREE_RANGE: PortRange = PortRange {
    start: 1024,
    end: 65535,
};

#[derive(Debug, Parser)]
#[command(
    name = "portscope",
    version,
    about = "Developer port intelligence CLI for Windows: diagnostics, Docker, watch, snapshots, and JSON",
    long_about = "Inspect occupied TCP/UDP ports, diagnose why a port can or cannot be used, \
                  inspect Windows excluded ranges and network interfaces, correlate Docker \
                  published ports with containers, watch for changes, filter and search entries, \
                  use TOML port profiles, and save or diff JSON snapshots.",
    propagate_version = true,
    after_help = "Examples:\n  portscope\n  portscope occupied --protocol tcp\n  portscope occupied --docker --process python.exe\n  portscope free --range 3000-9000 --protocol both\n  portscope check 5432 --protocol tcp\n  portscope inspect 5432 --detailed\n  portscope reserved\n  portscope docker\n  portscope interfaces\n  portscope watch --interval 3 --protocol tcp --docker\n  portscope search postgres\n  portscope profile list\n  portscope profile development\n  portscope snapshot save baseline\n  portscope diff before after\n  portscope export --format json --detail detailed --output ports.json\n  portscope export --format md --detail detailed --output ports.md"
)]
pub struct Cli {
    /// Disable colored terminal output (also honors NO_COLOR)
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Skip Docker integration entirely
    #[arg(long, global = true)]
    pub no_docker: bool,

    /// Docker context to use for this invocation only (never changes the global Docker context)
    #[arg(long, global = true, value_name = "NAME")]
    pub context: Option<String>,

    /// Path to a PortScope TOML profile configuration file (default: %APPDATA%\PortScope\config.toml)
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Directory for snapshots (default: %LOCALAPPDATA%\PortScope\snapshots)
    #[arg(long = "snapshot-dir", global = true, value_name = "DIR")]
    pub snapshot_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show occupied ports (TCP listening, UDP bound, Docker-published)
    Occupied(OccupiedArgs),

    /// Find port ranges that are not currently bound
    Free(FreeArgs),

    /// Diagnose whether a port can be bound, and why not
    Check(CheckArgs),

    /// Show all known details for one local port
    Inspect(InspectArgs),

    /// Show Windows reserved and excluded port ranges
    Reserved(ReservedArgs),

    /// Show Windows network interfaces and their addresses
    Interfaces(InterfacesArgs),

    /// Inspect Docker containers and published port mappings
    Docker(DockerArgs),

    /// Watch for port, process, and Docker mapping changes
    Watch(WatchArgs),

    /// Search occupied ports across process, Docker, address, and interface fields
    Search(SearchArgs),

    /// List, show, or run named port inspection profiles
    Profile(ProfileArgs),

    /// Save, list, and show JSON port snapshots
    Snapshot(SnapshotArgs),

    /// Compare two snapshots and report endpoint changes
    Diff(DiffArgs),

    /// Export occupied ports or free ranges as TXT, Markdown, CSV, or JSON
    Export(ExportArgs),
}

#[derive(Debug, Args)]
pub struct OccupiedArgs {
    /// Protocol filter
    #[arg(long = "protocol", visible_alias = "proto", value_enum, default_value_t = ProtocolFilter::Both)]
    pub proto: ProtocolFilter,

    /// Include every TCP state and remote endpoints, plus process and Docker details
    #[arg(long)]
    pub detailed: bool,

    /// Only entries associated with Docker mappings
    #[arg(long)]
    pub docker: bool,

    /// Only entries on this exact local port
    #[arg(long, value_parser = parse_port)]
    pub port: Option<u16>,

    /// Only entries whose local port is inside START-END
    #[arg(long = "port-range", value_parser = parse_port_range)]
    pub port_range: Option<PortRange>,

    /// Only entries bound to this local IP address (or matching address text)
    #[arg(long, value_name = "ADDRESS")]
    pub address: Option<String>,

    /// Only entries in this address family (ipv4 or ipv6)
    #[arg(long, value_parser = parse_family)]
    pub family: Option<AddressFamily>,

    /// Only entries whose process name or executable path contains this text
    #[arg(long, value_name = "NAME")]
    pub process: Option<String>,

    /// Only entries owned by this process ID
    #[arg(long, value_name = "PID")]
    pub pid: Option<u32>,

    /// Only entries whose Docker container name or ID contains this text
    #[arg(long, value_name = "NAME")]
    pub container: Option<String>,

    /// Only entries whose Docker image contains this text
    #[arg(long, value_name = "IMAGE")]
    pub image: Option<String>,

    /// Only entries whose Docker Compose project contains this text
    #[arg(
        long = "compose-project",
        visible_alias = "project",
        value_name = "NAME"
    )]
    pub compose_project: Option<String>,

    /// Only entries whose Docker Compose service contains this text
    #[arg(
        long = "compose-service",
        visible_alias = "service",
        value_name = "NAME"
    )]
    pub compose_service: Option<String>,

    /// Only entries bound to an IP address owned by this interface name or alias
    #[arg(long, value_name = "NAME")]
    pub interface: Option<String>,

    /// Only entries whose TCP state contains this text (for example listening)
    #[arg(long, value_name = "STATE")]
    pub state: Option<String>,
}

impl OccupiedArgs {
    pub fn entry_filter(&self) -> EntryFilter {
        EntryFilter {
            protocol: Some(self.proto),
            port: self.port,
            port_range: self.port_range,
            address: self.address.clone(),
            family: self.family,
            process: self.process.clone(),
            pid: self.pid,
            container: self.container.clone(),
            image: self.image.clone(),
            compose_project: self.compose_project.clone(),
            compose_service: self.compose_service.clone(),
            interface: self.interface.clone(),
            state: self.state.clone(),
            docker: self.docker,
            source: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.entry_filter().validate()
    }
}

#[derive(Debug, Args)]
pub struct FreeArgs {
    /// Inclusive port range to check (START-END or a single port)
    #[arg(long, value_parser = parse_port_range, default_value = "1024-65535")]
    pub range: PortRange,

    /// Protocol filter
    #[arg(long = "protocol", visible_alias = "proto", value_enum, default_value_t = ProtocolFilter::Tcp)]
    pub proto: ProtocolFilter,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Local port number to diagnose (1-65535)
    #[arg(value_parser = parse_port)]
    pub port: u16,

    /// Protocol to diagnose
    #[arg(long = "protocol", visible_alias = "proto", value_enum, default_value_t = ProtocolFilter::Both)]
    pub protocol: ProtocolFilter,

    /// Local bind address to test (IPv4 or IPv6 literal; defaults to probing both wildcard families)
    #[arg(long, value_name = "ADDRESS", value_parser = parse_bind_address)]
    pub address: Option<BindAddress>,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Local port number to inspect (1-65535)
    #[arg(value_parser = parse_port)]
    pub port: u16,

    /// Protocol filter
    #[arg(long = "protocol", visible_alias = "proto", value_enum, default_value_t = ProtocolFilter::Both)]
    pub proto: ProtocolFilter,

    /// Include process, Docker, interface, and address details
    #[arg(long)]
    pub detailed: bool,
}

#[derive(Debug, Args)]
pub struct ReservedArgs {
    /// Protocol filter
    #[arg(long = "protocol", visible_alias = "proto", value_enum, default_value_t = ProtocolFilter::Both)]
    pub protocol: ProtocolFilter,
}

#[derive(Debug, Args)]
pub struct InterfacesArgs {}

#[derive(Debug, Args)]
pub struct DockerArgs {}

#[derive(Debug, Args)]
pub struct WatchArgs {
    /// Polling interval in seconds
    #[arg(long, value_parser = parse_positive_seconds, default_value_t = 3.0)]
    pub interval: f64,

    /// Protocol filter
    #[arg(long = "protocol", visible_alias = "proto", value_enum, default_value_t = ProtocolFilter::Both)]
    pub protocol: ProtocolFilter,

    /// Include Docker published mappings and metadata (refreshed less often than sockets)
    #[arg(long)]
    pub docker: bool,

    /// Docker refresh interval in seconds (used with --docker)
    #[arg(long = "docker-interval", value_parser = parse_positive_seconds, default_value_t = 15.0)]
    pub docker_interval: f64,

    /// Stop after this many polling cycles including the baseline (default: run until Ctrl+C)
    #[arg(long, value_name = "N")]
    pub iterations: Option<u64>,
}

impl WatchArgs {
    pub fn validate(&self) -> Result<(), String> {
        if !self.interval.is_finite() || self.interval <= 0.0 {
            return Err("--interval must be a positive number of seconds".to_string());
        }
        if !self.docker_interval.is_finite() || self.docker_interval <= 0.0 {
            return Err("--docker-interval must be a positive number of seconds".to_string());
        }
        if self.iterations == Some(0) {
            return Err("--iterations must be at least 1".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Args)]
pub struct SearchArgs {
    /// Text to search for (case-insensitive; multiple words must all match)
    #[arg(value_name = "QUERY", value_parser = parse_search_query)]
    pub query: String,

    /// Protocol filter
    #[arg(long = "protocol", visible_alias = "proto", value_enum, default_value_t = ProtocolFilter::Both)]
    pub proto: ProtocolFilter,

    /// Show detailed process, Docker, and interface information for matches
    #[arg(long)]
    pub detailed: bool,
}

#[derive(Debug, Args)]
#[command(
    args_conflicts_with_subcommands = true,
    subcommand_precedence_over_arg = true
)]
pub struct ProfileArgs {
    /// Profile name to run
    #[arg(value_name = "NAME")]
    pub name: Option<String>,

    /// Override the profile's protocol preference
    #[arg(long = "protocol", visible_alias = "proto", value_enum)]
    pub proto: Option<ProtocolFilter>,

    /// Force detailed output
    #[arg(long)]
    pub detailed: bool,

    #[command(subcommand)]
    pub command: Option<ProfileCommand>,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List built-in and configured profiles
    List,
    /// Show one profile definition
    Show {
        /// Profile name
        #[arg(value_name = "NAME")]
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct SnapshotArgs {
    #[command(subcommand)]
    pub command: SnapshotCommand,
}

#[derive(Debug, Subcommand)]
pub enum SnapshotCommand {
    /// Save a new snapshot (never overwrites an existing snapshot)
    Save(SnapshotSaveArgs),
    /// List saved snapshots
    List,
    /// Show a saved snapshot summary
    Show(SnapshotShowArgs),
}

#[derive(Debug, Args)]
pub struct SnapshotSaveArgs {
    /// Snapshot name (letters, digits, '.', '_', '-')
    #[arg(value_name = "NAME")]
    pub name: String,

    /// Custom output file or existing directory (default: snapshot directory)
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SnapshotShowArgs {
    /// Snapshot name or path to a snapshot JSON file
    #[arg(value_name = "NAME")]
    pub name: String,

    /// Print the canonical snapshot JSON document instead of a summary
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Older snapshot name or path
    #[arg(value_name = "BEFORE")]
    pub before: String,

    /// Newer snapshot name or path
    #[arg(value_name = "AFTER")]
    pub after: String,

    /// Print the diff as structured JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Output format
    #[arg(short, long, value_enum, default_value_t = ExportFormat::Md)]
    pub format: ExportFormat,

    /// Output level: minimal essentials or detailed metadata
    #[arg(short, long, value_enum, default_value_t = DetailLevel::Minimal)]
    pub detail: DetailLevel,

    /// Output file path, or an existing directory for the default filename
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// What to export
    #[arg(long, value_enum, default_value_t = ExportScope::Occupied)]
    pub scope: ExportScope,

    /// Protocol filter (defaults to both for occupied and tcp for free)
    #[arg(long = "protocol", visible_alias = "proto", value_enum)]
    pub proto: Option<ProtocolFilter>,

    /// Port range to check (free scope only; default 1024-65535)
    #[arg(long, value_parser = parse_port_range)]
    pub range: Option<PortRange>,

    /// Include every TCP state in minimal exports (occupied scope only; implied by --detail detailed)
    #[arg(long)]
    pub all_states: bool,

    /// Explicitly request Docker inspection (enabled by default unless --no-docker is set)
    #[arg(long)]
    pub docker: bool,
}

impl ExportArgs {
    pub fn effective_proto(&self) -> ProtocolFilter {
        self.proto.unwrap_or(match self.scope {
            ExportScope::Occupied => ProtocolFilter::Both,
            ExportScope::Free => ProtocolFilter::Tcp,
        })
    }

    pub fn effective_range(&self) -> PortRange {
        self.range.unwrap_or(DEFAULT_FREE_RANGE)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.scope == ExportScope::Occupied && self.range.is_some() {
            return Err("--range is only valid with --scope free".to_string());
        }
        if self.scope == ExportScope::Free && self.all_states {
            return Err("--all-states is only valid with --scope occupied".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProtocolFilter {
    Tcp,
    Udp,
    #[value(alias = "all")]
    Both,
}

impl ProtocolFilter {
    pub const fn matches(self, protocol: Protocol) -> bool {
        match self {
            Self::Tcp => matches!(protocol, Protocol::Tcp),
            Self::Udp => matches!(protocol, Protocol::Udp),
            Self::Both => true,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Both => "TCP + UDP",
        }
    }
}

impl std::fmt::Display for ProtocolFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    Txt,
    #[value(name = "md", alias = "markdown")]
    Md,
    Csv,
    Json,
}

impl ExportFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::Md => "md",
            Self::Csv => "csv",
            Self::Json => "json",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Txt => "TXT",
            Self::Md => "Markdown",
            Self::Csv => "CSV",
            Self::Json => "JSON",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DetailLevel {
    Minimal,
    Detailed,
}

impl DetailLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Detailed => "detailed",
        }
    }

    pub const fn is_detailed(self) -> bool {
        matches!(self, Self::Detailed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportScope {
    Occupied,
    Free,
}

impl ExportScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Occupied => "occupied",
            Self::Free => "free",
        }
    }
}

pub fn parse_port_range(input: &str) -> Result<PortRange, String> {
    PortRange::parse(input)
}

pub fn parse_port(input: &str) -> Result<u16, String> {
    let trimmed = input.trim();
    let value: u32 = trimmed.parse().map_err(|_| {
        format!("invalid port '{input}': ports must be numbers between 1 and 65535")
    })?;
    if value == 0 || value > 65535 {
        return Err(format!(
            "port {value} is out of range: ports must be between 1 and 65535"
        ));
    }
    Ok(value as u16)
}

pub fn parse_family(input: &str) -> Result<AddressFamily, String> {
    AddressFamily::from_token(input)
        .ok_or_else(|| format!("invalid address family '{input}': expected ipv4 or ipv6"))
}

pub fn parse_bind_address(input: &str) -> Result<BindAddress, String> {
    input.parse::<BindAddress>()
}

pub fn parse_positive_seconds(input: &str) -> Result<f64, String> {
    let trimmed = input.trim();
    let value: f64 = trimmed
        .parse()
        .map_err(|_| format!("invalid number of seconds '{input}'"))?;
    if !value.is_finite() || value <= 0.0 {
        return Err(format!(
            "invalid number of seconds '{input}': value must be greater than 0"
        ));
    }
    Ok(value)
}

pub fn parse_search_query(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("search query cannot be empty".to_string());
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn parses_empty_command_line_as_overview() {
        let cli = Cli::try_parse_from(["portscope"]).unwrap();
        assert!(cli.command.is_none());
        assert!(!cli.no_color);
        assert!(!cli.no_docker);
        assert_eq!(cli.context, None);
        assert_eq!(cli.config, None);
        assert_eq!(cli.snapshot_dir, None);
    }

    #[test]
    fn parses_global_flags_before_and_after_subcommand() {
        let cli =
            Cli::try_parse_from(["portscope", "occupied", "--no-docker", "--no-color"]).unwrap();
        assert!(cli.no_docker);
        assert!(cli.no_color);
        assert!(matches!(cli.command, Some(Command::Occupied(_))));

        let cli =
            Cli::try_parse_from(["portscope", "--context", "desktop-linux", "occupied"]).unwrap();
        assert_eq!(cli.context.as_deref(), Some("desktop-linux"));

        let cli = Cli::try_parse_from([
            "portscope",
            "snapshot",
            "list",
            "--snapshot-dir",
            "C:\\temp\\snaps",
            "--config",
            "C:\\temp\\config.toml",
        ])
        .unwrap();
        assert_eq!(cli.snapshot_dir, Some(PathBuf::from("C:\\temp\\snaps")));
        assert_eq!(cli.config, Some(PathBuf::from("C:\\temp\\config.toml")));
    }

    #[test]
    fn occupied_defaults_to_both_protocols_and_compact_view() {
        let cli = Cli::try_parse_from(["portscope", "occupied"]).unwrap();
        let Some(Command::Occupied(args)) = cli.command else {
            panic!("expected occupied command");
        };
        assert_eq!(args.proto, ProtocolFilter::Both);
        assert!(!args.detailed);
        assert!(!args.entry_filter().is_empty());
        assert_eq!(args.entry_filter().protocol, Some(ProtocolFilter::Both));
    }

    #[test]
    fn occupied_accepts_protocol_alias_and_combined_filters() {
        let cli = Cli::try_parse_from([
            "portscope",
            "occupied",
            "--protocol",
            "tcp",
            "--docker",
            "--process",
            "python.exe",
            "--port-range",
            "3000-9000",
            "--address",
            "127.0.0.1",
            "--family",
            "ipv4",
            "--pid",
            "42",
            "--container",
            "web",
            "--image",
            "nginx",
            "--compose-project",
            "shop",
            "--compose-service",
            "frontend",
            "--interface",
            "Ethernet",
            "--state",
            "listen",
        ])
        .unwrap();
        let Some(Command::Occupied(args)) = cli.command else {
            panic!("expected occupied command");
        };
        assert_eq!(args.proto, ProtocolFilter::Tcp);
        let filter = args.entry_filter();
        assert!(filter.docker);
        assert_eq!(filter.process.as_deref(), Some("python.exe"));
        assert_eq!(
            filter.port_range,
            Some(PortRange {
                start: 3000,
                end: 9000
            })
        );
        assert_eq!(filter.address.as_deref(), Some("127.0.0.1"));
        assert_eq!(filter.family, Some(AddressFamily::Ipv4));
        assert_eq!(filter.pid, Some(42));
        assert_eq!(filter.container.as_deref(), Some("web"));
        assert_eq!(filter.image.as_deref(), Some("nginx"));
        assert_eq!(filter.compose_project.as_deref(), Some("shop"));
        assert_eq!(filter.compose_service.as_deref(), Some("frontend"));
        assert_eq!(filter.interface.as_deref(), Some("Ethernet"));
        assert_eq!(filter.state.as_deref(), Some("listen"));

        let cli = Cli::try_parse_from(["portscope", "occupied", "--proto", "udp"]).unwrap();
        let Some(Command::Occupied(args)) = cli.command else {
            panic!("expected occupied command");
        };
        assert_eq!(args.proto, ProtocolFilter::Udp);
    }

    #[test]
    fn occupied_rejects_conflicting_port_filters() {
        let cli = Cli::try_parse_from([
            "portscope",
            "occupied",
            "--port",
            "80",
            "--port-range",
            "3000-4000",
        ])
        .unwrap();
        let Some(Command::Occupied(args)) = cli.command else {
            panic!("expected occupied command");
        };
        assert!(args.validate().is_err());
    }

    #[test]
    fn free_defaults_to_tcp_and_unprivileged_range() {
        let cli = Cli::try_parse_from(["portscope", "free"]).unwrap();
        let Some(Command::Free(args)) = cli.command else {
            panic!("expected free command");
        };
        assert_eq!(args.proto, ProtocolFilter::Tcp);
        assert_eq!(args.range, DEFAULT_FREE_RANGE);
    }

    #[test]
    fn parses_free_custom_range_and_protocol_aliases() {
        let cli = Cli::try_parse_from([
            "portscope",
            "free",
            "--range",
            "3000-9000",
            "--proto",
            "all",
        ])
        .unwrap();
        let Some(Command::Free(args)) = cli.command else {
            panic!("expected free command");
        };
        assert_eq!(
            args.range,
            PortRange {
                start: 3000,
                end: 9000
            }
        );
        assert_eq!(args.proto, ProtocolFilter::Both);

        let cli = Cli::try_parse_from([
            "portscope",
            "free",
            "--range",
            "3000-9000",
            "--protocol",
            "udp",
        ])
        .unwrap();
        let Some(Command::Free(args)) = cli.command else {
            panic!("expected free command");
        };
        assert_eq!(args.proto, ProtocolFilter::Udp);

        let invalid = Cli::try_parse_from(["portscope", "free", "--range", "9000-3000"]);
        assert!(invalid.is_err());
    }

    #[test]
    fn validates_inspect_port_bounds() {
        assert!(Cli::try_parse_from(["portscope", "inspect", "5432"]).is_ok());
        assert!(Cli::try_parse_from(["portscope", "inspect", "0"]).is_err());
        assert!(Cli::try_parse_from(["portscope", "inspect", "65536"]).is_err());
        assert!(Cli::try_parse_from(["portscope", "inspect", "http"]).is_err());
        let cli = Cli::try_parse_from([
            "portscope",
            "inspect",
            "5432",
            "--detailed",
            "--protocol",
            "udp",
        ])
        .unwrap();
        let Some(Command::Inspect(args)) = cli.command else {
            panic!("expected inspect command");
        };
        assert!(args.detailed);
        assert_eq!(args.proto, ProtocolFilter::Udp);
    }

    #[test]
    fn parses_check_arguments_and_validates_address() {
        let cli = Cli::try_parse_from([
            "portscope",
            "check",
            "5432",
            "--protocol",
            "tcp",
            "--address",
            "127.0.0.1",
        ])
        .unwrap();
        let Some(Command::Check(args)) = cli.command else {
            panic!("expected check command");
        };
        assert_eq!(args.port, 5432);
        assert_eq!(args.protocol, ProtocolFilter::Tcp);
        assert_eq!(
            args.address.unwrap().ip,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );

        let cli = Cli::try_parse_from(["portscope", "check", "5353"]).unwrap();
        let Some(Command::Check(args)) = cli.command else {
            panic!("expected check command");
        };
        assert_eq!(args.protocol, ProtocolFilter::Both);
        assert!(args.address.is_none());

        let cli = Cli::try_parse_from([
            "portscope",
            "check",
            "53",
            "--proto",
            "udp",
            "--address",
            "::1",
        ])
        .unwrap();
        let Some(Command::Check(args)) = cli.command else {
            panic!("expected check command");
        };
        assert_eq!(args.protocol, ProtocolFilter::Udp);
        assert!(args.address.unwrap().ip.is_ipv6());

        assert!(
            Cli::try_parse_from(["portscope", "check", "1", "--address", "localhost"]).is_err()
        );
        assert!(Cli::try_parse_from(["portscope", "check", "0"]).is_err());
    }

    #[test]
    fn parses_reserved_interfaces_and_docker_commands() {
        let cli = Cli::try_parse_from(["portscope", "reserved", "--protocol", "udp"]).unwrap();
        let Some(Command::Reserved(args)) = cli.command else {
            panic!("expected reserved command");
        };
        assert_eq!(args.protocol, ProtocolFilter::Udp);

        let cli = Cli::try_parse_from(["portscope", "interfaces"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Interfaces(_))));

        let cli =
            Cli::try_parse_from(["portscope", "docker", "--context", "desktop-linux"]).unwrap();
        assert_eq!(cli.context.as_deref(), Some("desktop-linux"));
        assert!(matches!(cli.command, Some(Command::Docker(_))));
    }

    #[test]
    fn parses_watch_options_and_rejects_invalid_intervals() {
        let cli = Cli::try_parse_from(["portscope", "watch"]).unwrap();
        let Some(Command::Watch(args)) = cli.command else {
            panic!("expected watch command");
        };
        assert_eq!(args.interval, 3.0);
        assert_eq!(args.docker_interval, 15.0);
        assert_eq!(args.protocol, ProtocolFilter::Both);
        assert!(!args.docker);
        assert_eq!(args.iterations, None);
        assert!(args.validate().is_ok());

        let cli = Cli::try_parse_from([
            "portscope",
            "watch",
            "--interval",
            "0.5",
            "--protocol",
            "tcp",
            "--docker",
            "--docker-interval",
            "10",
            "--iterations",
            "2",
        ])
        .unwrap();
        let Some(Command::Watch(args)) = cli.command else {
            panic!("expected watch command");
        };
        assert_eq!(args.interval, 0.5);
        assert_eq!(args.docker_interval, 10.0);
        assert_eq!(args.protocol, ProtocolFilter::Tcp);
        assert!(args.docker);
        assert_eq!(args.iterations, Some(2));

        assert!(Cli::try_parse_from(["portscope", "watch", "--interval", "0"]).is_err());
        assert!(Cli::try_parse_from(["portscope", "watch", "--interval", "-1"]).is_err());
        assert!(Cli::try_parse_from(["portscope", "watch", "--docker-interval", "0"]).is_err());
        let cli = Cli::try_parse_from(["portscope", "watch", "--iterations", "0"]).unwrap();
        let Some(Command::Watch(args)) = cli.command else {
            panic!("expected watch command");
        };
        assert!(args.validate().is_err());
    }

    #[test]
    fn parses_search_query_and_protocol() {
        let cli = Cli::try_parse_from(["portscope", "search", "postgres"]).unwrap();
        let Some(Command::Search(args)) = cli.command else {
            panic!("expected search command");
        };
        assert_eq!(args.query, "postgres");
        assert_eq!(args.proto, ProtocolFilter::Both);
        assert!(!args.detailed);

        let cli = Cli::try_parse_from([
            "portscope",
            "search",
            "python tcp",
            "--protocol",
            "tcp",
            "--detailed",
        ])
        .unwrap();
        let Some(Command::Search(args)) = cli.command else {
            panic!("expected search command");
        };
        assert_eq!(args.query, "python tcp");
        assert!(args.detailed);
        assert_eq!(args.proto, ProtocolFilter::Tcp);
        assert!(Cli::try_parse_from(["portscope", "search", " "]).is_err());
    }

    #[test]
    fn parses_profile_subcommands_and_run_positional() {
        let cli = Cli::try_parse_from(["portscope", "profile", "list"]).unwrap();
        let Some(Command::Profile(args)) = cli.command else {
            panic!("expected profile command");
        };
        assert!(matches!(args.command, Some(ProfileCommand::List)));

        let cli = Cli::try_parse_from(["portscope", "profile", "show", "development"]).unwrap();
        let Some(Command::Profile(args)) = cli.command else {
            panic!("expected profile command");
        };
        let Some(ProfileCommand::Show { name }) = args.command else {
            panic!("expected profile show");
        };
        assert_eq!(name, "development");

        let cli = Cli::try_parse_from(["portscope", "profile", "development"]).unwrap();
        let Some(Command::Profile(args)) = cli.command else {
            panic!("expected profile command");
        };
        assert_eq!(args.name.as_deref(), Some("development"));
        assert!(args.command.is_none());

        let cli = Cli::try_parse_from([
            "portscope",
            "profile",
            "development",
            "--detailed",
            "--protocol",
            "udp",
        ])
        .unwrap();
        let Some(Command::Profile(args)) = cli.command else {
            panic!("expected profile command");
        };
        assert!(args.detailed);
        assert_eq!(args.proto, Some(ProtocolFilter::Udp));
    }

    #[test]
    fn parses_snapshot_and_diff_commands() {
        let cli = Cli::try_parse_from(["portscope", "snapshot", "save", "before-docker"]).unwrap();
        let Some(Command::Snapshot(args)) = cli.command else {
            panic!("expected snapshot command");
        };
        let SnapshotCommand::Save(save) = args.command else {
            panic!("expected save");
        };
        assert_eq!(save.name, "before-docker");
        assert!(save.output.is_none());

        let cli = Cli::try_parse_from([
            "portscope",
            "snapshot",
            "save",
            "baseline",
            "--output",
            "C:\\snaps\\baseline.json",
        ])
        .unwrap();
        let Some(Command::Snapshot(args)) = cli.command else {
            panic!("expected snapshot command");
        };
        let SnapshotCommand::Save(save) = args.command else {
            panic!("expected save");
        };
        assert_eq!(save.output, Some(PathBuf::from("C:\\snaps\\baseline.json")));

        let cli = Cli::try_parse_from(["portscope", "snapshot", "list"]).unwrap();
        let Some(Command::Snapshot(args)) = cli.command else {
            panic!("expected snapshot command");
        };
        assert!(matches!(args.command, SnapshotCommand::List));

        let cli =
            Cli::try_parse_from(["portscope", "snapshot", "show", "baseline", "--json"]).unwrap();
        let Some(Command::Snapshot(args)) = cli.command else {
            panic!("expected snapshot command");
        };
        let SnapshotCommand::Show(show) = args.command else {
            panic!("expected show");
        };
        assert_eq!(show.name, "baseline");
        assert!(show.json);

        let cli = Cli::try_parse_from(["portscope", "diff", "before", "after", "--json"]).unwrap();
        let Some(Command::Diff(args)) = cli.command else {
            panic!("expected diff command");
        };
        assert_eq!(args.before, "before");
        assert_eq!(args.after, "after");
        assert!(args.json);
    }

    #[test]
    fn export_defaults_and_effective_values() {
        let cli = Cli::try_parse_from(["portscope", "export"]).unwrap();
        let Some(Command::Export(args)) = cli.command else {
            panic!("expected export command");
        };
        assert_eq!(args.format, ExportFormat::Md);
        assert_eq!(args.detail, DetailLevel::Minimal);
        assert_eq!(args.scope, ExportScope::Occupied);
        assert_eq!(args.effective_proto(), ProtocolFilter::Both);
        assert_eq!(args.effective_range(), DEFAULT_FREE_RANGE);
        assert!(args.validate().is_ok());

        let cli = Cli::try_parse_from([
            "portscope",
            "export",
            "--format",
            "csv",
            "--detail",
            "detailed",
            "--scope",
            "free",
            "--range",
            "3000-3100",
        ])
        .unwrap();
        let Some(Command::Export(args)) = cli.command else {
            panic!("expected export command");
        };
        assert_eq!(args.effective_proto(), ProtocolFilter::Tcp);
        assert_eq!(
            args.effective_range(),
            PortRange {
                start: 3000,
                end: 3100
            }
        );
        assert_eq!(args.format, ExportFormat::Csv);
    }

    #[test]
    fn export_accepts_json_protocol_alias_and_docker_flag() {
        let cli = Cli::try_parse_from([
            "portscope",
            "export",
            "--format",
            "json",
            "--detail",
            "detailed",
            "--output",
            "ports.json",
            "--docker",
            "--protocol",
            "udp",
        ])
        .unwrap();
        let Some(Command::Export(args)) = cli.command else {
            panic!("expected export command");
        };
        assert_eq!(args.format, ExportFormat::Json);
        assert_eq!(args.format.extension(), "json");
        assert_eq!(args.format.label(), "JSON");
        assert_eq!(args.detail, DetailLevel::Detailed);
        assert_eq!(args.output, Some(PathBuf::from("ports.json")));
        assert!(args.docker);
        assert_eq!(args.effective_proto(), ProtocolFilter::Udp);

        let cli =
            Cli::try_parse_from(["portscope", "export", "--proto", "both", "--format", "json"])
                .unwrap();
        let Some(Command::Export(args)) = cli.command else {
            panic!("expected export command");
        };
        assert_eq!(args.effective_proto(), ProtocolFilter::Both);
    }

    #[test]
    fn export_rejects_inapplicable_options() {
        let cli = Cli::try_parse_from([
            "portscope",
            "export",
            "--scope",
            "occupied",
            "--range",
            "3000-3001",
        ])
        .unwrap();
        let Some(Command::Export(args)) = cli.command else {
            panic!("expected export command");
        };
        assert!(args.validate().unwrap_err().contains("--scope free"));

        let cli = Cli::try_parse_from(["portscope", "export", "--scope", "free", "--all-states"])
            .unwrap();
        let Some(Command::Export(args)) = cli.command else {
            panic!("expected export command");
        };
        assert!(args.validate().unwrap_err().contains("--scope occupied"));
    }

    #[test]
    fn export_accepts_markdown_alias_and_md_name() {
        let cli = Cli::try_parse_from(["portscope", "export", "--format", "markdown"]).unwrap();
        let Some(Command::Export(args)) = cli.command else {
            panic!("expected export command");
        };
        assert_eq!(args.format, ExportFormat::Md);

        let cli = Cli::try_parse_from(["portscope", "export", "--format", "md"]).unwrap();
        let Some(Command::Export(args)) = cli.command else {
            panic!("expected export command");
        };
        assert_eq!(args.format, ExportFormat::Md);
    }

    #[test]
    fn parses_extended_help_commands() {
        let help = Cli::command().render_help().to_string();
        for token in [
            "occupied",
            "free",
            "check",
            "inspect",
            "reserved",
            "interfaces",
            "docker",
            "watch",
            "search",
            "profile",
            "snapshot",
            "diff",
            "export",
        ] {
            assert!(help.contains(token), "help should mention {token}");
        }
    }
}
