use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::model::{PortRange, Protocol};

pub const DEFAULT_FREE_RANGE: PortRange = PortRange {
    start: 1024,
    end: 65535,
};

#[derive(Debug, Parser)]
#[command(
    name = "portscope",
    version,
    about = "Fast Windows port inspector with Docker mapping awareness",
    long_about = "Inspect occupied TCP/UDP ports, find ports that are not currently bound, \
                  identify owning processes, and correlate Docker-published host ports with containers.",
    propagate_version = true,
    after_help = "Examples:\n  portscope\n  portscope occupied --proto tcp\n  portscope occupied --detailed\n  portscope free --range 3000-9000 --proto both\n  portscope inspect 5432\n  portscope export --format md --detail detailed --output ports.md\n  portscope export --scope free --range 3000-9000 --format csv --output free.csv"
)]
pub struct Cli {
    /// Disable colored terminal output
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Skip Docker integration entirely
    #[arg(long, global = true)]
    pub no_docker: bool,

    /// Docker context to use instead of the active context
    #[arg(long, global = true, value_name = "NAME")]
    pub context: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show occupied ports (TCP listening, UDP bound, Docker-published)
    Occupied(OccupiedArgs),

    /// Find port ranges that are not currently bound
    Free(FreeArgs),

    /// Show all known details for one local port
    Inspect(InspectArgs),

    /// Export occupied ports or free ranges as TXT, Markdown, or CSV
    Export(ExportArgs),
}

#[derive(Debug, Args)]
pub struct OccupiedArgs {
    /// Protocol filter
    #[arg(long, value_enum, default_value_t = ProtocolFilter::Both)]
    pub proto: ProtocolFilter,

    /// Include every TCP state and remote endpoints
    #[arg(long)]
    pub detailed: bool,
}

#[derive(Debug, Args)]
pub struct FreeArgs {
    /// Inclusive port range to check (START-END or a single port)
    #[arg(long, value_parser = parse_port_range, default_value = "1024-65535")]
    pub range: PortRange,

    /// Protocol filter
    #[arg(long, value_enum, default_value_t = ProtocolFilter::Tcp)]
    pub proto: ProtocolFilter,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Local port number to inspect (1-65535)
    #[arg(value_parser = parse_port)]
    pub port: u16,

    /// Protocol filter
    #[arg(long, value_enum, default_value_t = ProtocolFilter::Both)]
    pub proto: ProtocolFilter,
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
    #[arg(long, value_enum)]
    pub proto: Option<ProtocolFilter>,

    /// Port range to check (free scope only; default 1024-65535)
    #[arg(long, value_parser = parse_port_range)]
    pub range: Option<PortRange>,

    /// Include every TCP state in minimal exports (occupied scope only; implied by --detail detailed)
    #[arg(long)]
    pub all_states: bool,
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
}

impl ExportFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::Md => "md",
            Self::Csv => "csv",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Txt => "TXT",
            Self::Md => "Markdown",
            Self::Csv => "CSV",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_empty_command_line_as_overview() {
        let cli = Cli::try_parse_from(["portscope"]).unwrap();
        assert!(cli.command.is_none());
        assert!(!cli.no_color);
        assert!(!cli.no_docker);
        assert_eq!(cli.context, None);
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
    }

    #[test]
    fn occupied_defaults_to_both_protocols_and_compact_view() {
        let cli = Cli::try_parse_from(["portscope", "occupied"]).unwrap();
        let Some(Command::Occupied(args)) = cli.command else {
            panic!("expected occupied command");
        };
        assert_eq!(args.proto, ProtocolFilter::Both);
        assert!(!args.detailed);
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

        let invalid = Cli::try_parse_from(["portscope", "free", "--range", "9000-3000"]);
        assert!(invalid.is_err());
    }

    #[test]
    fn validates_inspect_port_bounds() {
        assert!(Cli::try_parse_from(["portscope", "inspect", "5432"]).is_ok());
        assert!(Cli::try_parse_from(["portscope", "inspect", "0"]).is_err());
        assert!(Cli::try_parse_from(["portscope", "inspect", "65536"]).is_err());
        assert!(Cli::try_parse_from(["portscope", "inspect", "http"]).is_err());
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
    }
}
