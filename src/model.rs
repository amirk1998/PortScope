use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;

pub use crate::system::SystemInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    pub const fn lower(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        }
    }

    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }
}

impl fmt::Display for AddressFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketState {
    Listening,
    Bound,
    Established,
    SynSent,
    SynReceived,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
    DeleteTcb,
    Published,
    Unknown(u32),
}

impl SocketState {
    /// Maps a `MIB_TCP_STATE` value from `GetExtendedTcpTable`.
    pub fn from_mib_tcp_state(state: u32) -> Self {
        match state {
            1 => Self::Closed,
            2 => Self::Listening,
            3 => Self::SynSent,
            4 => Self::SynReceived,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            other => Self::Unknown(other),
        }
    }

    pub fn label(self) -> Cow<'static, str> {
        match self {
            Self::Listening => Cow::Borrowed("LISTENING"),
            Self::Bound => Cow::Borrowed("BOUND"),
            Self::Established => Cow::Borrowed("ESTABLISHED"),
            Self::SynSent => Cow::Borrowed("SYN_SENT"),
            Self::SynReceived => Cow::Borrowed("SYN_RECEIVED"),
            Self::FinWait1 => Cow::Borrowed("FIN_WAIT_1"),
            Self::FinWait2 => Cow::Borrowed("FIN_WAIT_2"),
            Self::CloseWait => Cow::Borrowed("CLOSE_WAIT"),
            Self::Closing => Cow::Borrowed("CLOSING"),
            Self::LastAck => Cow::Borrowed("LAST_ACK"),
            Self::TimeWait => Cow::Borrowed("TIME_WAIT"),
            Self::Closed => Cow::Borrowed("CLOSED"),
            Self::DeleteTcb => Cow::Borrowed("DELETE_TCB"),
            Self::Published => Cow::Borrowed("PUBLISHED"),
            Self::Unknown(code) => Cow::Owned(format!("UNKNOWN({code})")),
        }
    }
}

impl fmt::Display for SocketState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub name: Option<String>,
    pub executable_path: Option<String>,
}

impl ProcessInfo {
    pub fn empty() -> Self {
        Self {
            name: None,
            executable_path: None,
        }
    }
}

impl Default for ProcessInfo {
    fn default() -> Self {
        Self::empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerMapping {
    pub context: Option<String>,
    pub container_name: String,
    pub container_id: String,
    pub image: String,
    pub host_ip: IpAddr,
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: Protocol,
}

impl DockerMapping {
    pub fn short_container_id(&self) -> &str {
        let end = self
            .container_id
            .char_indices()
            .nth(12)
            .map_or(self.container_id.len(), |(index, _)| index);
        &self.container_id[..end]
    }

    pub fn host_endpoint(&self) -> String {
        format_endpoint(self.host_ip, self.host_port, 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntrySource {
    Windows,
    Docker,
}

impl EntrySource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Docker => "docker",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEntry {
    pub protocol: Protocol,
    pub address_family: AddressFamily,
    pub local_ip: IpAddr,
    pub local_scope_id: u32,
    pub local_port: u16,
    pub remote_ip: Option<IpAddr>,
    pub remote_scope_id: u32,
    pub remote_port: Option<u16>,
    pub state: SocketState,
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortEntry {
    pub protocol: Protocol,
    pub address_family: AddressFamily,
    pub local_ip: IpAddr,
    pub local_scope_id: u32,
    pub local_port: u16,
    pub remote_ip: Option<IpAddr>,
    pub remote_scope_id: u32,
    pub remote_port: Option<u16>,
    pub state: SocketState,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub docker_mappings: Vec<DockerMapping>,
    pub source: EntrySource,
}

impl PortEntry {
    pub fn is_docker_only(&self) -> bool {
        self.source == EntrySource::Docker
    }

    pub fn local_ip_text(&self) -> String {
        format_ip(self.local_ip, self.local_scope_id)
    }

    pub fn local_endpoint(&self) -> String {
        format_endpoint(self.local_ip, self.local_port, self.local_scope_id)
    }

    pub fn remote_ip_text(&self) -> Option<String> {
        self.remote_ip.map(|ip| format_ip(ip, self.remote_scope_id))
    }

    pub fn remote_endpoint(&self) -> Option<String> {
        self.remote_ip
            .zip(self.remote_port)
            .map(|(ip, port)| format_endpoint(ip, port, self.remote_scope_id))
    }
}

pub fn format_ip(ip: IpAddr, scope_id: u32) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if scope_id != 0 {
                format!("{v6}%{scope_id}")
            } else {
                v6.to_string()
            }
        }
    }
}

pub fn format_endpoint(ip: IpAddr, port: u16, scope_id: u32) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(_) => format!("[{}]:{port}", format_ip(ip, scope_id)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerStatus {
    Running,
    Unavailable,
    Disabled,
}

impl DockerStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Unavailable => "Unavailable",
            Self::Disabled => "Disabled",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DockerSnapshot {
    pub status: DockerStatus,
    pub context: Option<String>,
    pub mappings: Vec<DockerMapping>,
    pub warning: Option<String>,
}

impl DockerSnapshot {
    pub fn disabled() -> Self {
        Self {
            status: DockerStatus::Disabled,
            context: None,
            mappings: Vec::new(),
            warning: None,
        }
    }

    pub fn unavailable(context: Option<String>, warning: impl Into<String>) -> Self {
        Self {
            status: DockerStatus::Unavailable,
            context,
            mappings: Vec::new(),
            warning: Some(warning.into()),
        }
    }

    pub fn running(context: Option<String>, mappings: Vec<DockerMapping>) -> Self {
        Self {
            status: DockerStatus::Running,
            context,
            mappings,
            warning: None,
        }
    }

    pub fn basis_description(&self) -> String {
        match self.status {
            DockerStatus::Running => format!(
                "Windows socket table + Docker published ports (context {})",
                self.context.as_deref().unwrap_or("default")
            ),
            DockerStatus::Unavailable => {
                "Windows socket table only (Docker unavailable)".to_string()
            }
            DockerStatus::Disabled => "Windows socket table only (Docker disabled)".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub system: SystemInfo,
    pub docker: DockerSnapshot,
    pub entries: Vec<PortEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self, String> {
        if start == 0 || end == 0 {
            return Err("ports must be between 1 and 65535".to_string());
        }
        if start > end {
            return Err(format!("start port {start} is greater than end port {end}"));
        }
        Ok(Self { start, end })
    }

    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("port range cannot be empty; use START-END (for example 3000-9000)".into());
        }

        let parts: Vec<&str> = trimmed.split('-').collect();
        let (start_text, end_text) = match parts.as_slice() {
            [single] => {
                let value = parse_port_number(single.trim())?;
                return Ok(Self {
                    start: value,
                    end: value,
                });
            }
            [start, end] => (start.trim(), end.trim()),
            _ => {
                return Err(format!(
                    "invalid port range '{input}': use START-END (for example 3000-9000)"
                ));
            }
        };

        if start_text.is_empty() || end_text.is_empty() {
            return Err(format!(
                "invalid port range '{input}': both START and END are required"
            ));
        }

        let start = parse_port_number(start_text)?;
        let end = parse_port_number(end_text)?;
        Self::new(start, end).map_err(|message| format!("invalid port range '{input}': {message}"))
    }

    pub const fn port_count(self) -> u32 {
        self.end as u32 - self.start as u32 + 1
    }

    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }

    /// Formats a single-port range as `8080` and a wider range as `3000-3099`.
    pub fn compact(self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}-{}", self.start, self.end)
        }
    }
}

fn parse_port_number(text: &str) -> Result<u16, String> {
    if text.is_empty() {
        return Err("port number is missing".to_string());
    }
    let value: u32 = text
        .parse()
        .map_err(|_| format!("invalid port '{text}': ports must be numbers between 1 and 65535"))?;
    if value == 0 || value > 65535 {
        return Err(format!(
            "port {value} is out of range: ports must be between 1 and 65535"
        ));
    }
    Ok(value as u16)
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.start, self.end)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeSection {
    pub protocol: Protocol,
    pub ranges: Vec<PortRange>,
    pub free_port_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreePortsReport {
    pub requested_range: PortRange,
    pub sections: Vec<FreeSection>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_single_port_and_range() {
        assert_eq!(
            PortRange::parse("8080").unwrap(),
            PortRange {
                start: 8080,
                end: 8080
            }
        );
        assert_eq!(
            PortRange::parse(" 3000 - 9000 ").unwrap(),
            PortRange {
                start: 3000,
                end: 9000
            }
        );
        assert_eq!(
            PortRange::parse("1-65535").unwrap(),
            PortRange {
                start: 1,
                end: 65535
            }
        );
    }

    #[test]
    fn rejects_invalid_ranges() {
        for input in [
            "",
            "0",
            "0-10",
            "10-0",
            "9000-3000",
            "65536",
            "1-70000",
            "abc",
            "1-2-3",
            "3000-",
            "-3000",
        ] {
            assert!(
                PortRange::parse(input).is_err(),
                "expected '{input}' to be rejected"
            );
        }
        let message = PortRange::parse("9000-3000").unwrap_err();
        assert!(message.contains("greater than"));
        let message = PortRange::parse("65536").unwrap_err();
        assert!(message.contains("1 and 65535"));
    }

    #[test]
    fn range_helpers_and_formatting() {
        let range = PortRange {
            start: 3000,
            end: 3099,
        };
        assert_eq!(range.port_count(), 100);
        assert!(range.contains(3000));
        assert!(range.contains(3099));
        assert!(!range.contains(2999));
        assert!(
            !PortRange {
                start: 65535,
                end: 65535
            }
            .contains(0)
        );
        assert_eq!(range.to_string(), "3000-3099");
        assert_eq!(
            PortRange {
                start: 8080,
                end: 8080
            }
            .compact(),
            "8080"
        );
        assert_eq!(range.compact(), "3000-3099");
    }

    #[test]
    fn maps_all_tcp_states() {
        assert_eq!(SocketState::from_mib_tcp_state(2), SocketState::Listening);
        assert_eq!(SocketState::from_mib_tcp_state(5), SocketState::Established);
        assert_eq!(SocketState::from_mib_tcp_state(11), SocketState::TimeWait);
        assert_eq!(SocketState::from_mib_tcp_state(12), SocketState::DeleteTcb);
        assert_eq!(
            SocketState::from_mib_tcp_state(99),
            SocketState::Unknown(99)
        );
        assert_eq!(SocketState::Unknown(99).to_string(), "UNKNOWN(99)");
    }

    #[test]
    fn formats_ipv4_and_ipv6_endpoints() {
        let v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(format_endpoint(v4, 5432, 0), "127.0.0.1:5432");
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(format_endpoint(v6, 80, 0), "[::1]:80");
        let link_local = "fe80::1".parse::<Ipv6Addr>().unwrap();
        assert_eq!(
            format_endpoint(IpAddr::V6(link_local), 5353, 12),
            "[fe80::1%12]:5353"
        );
        assert_eq!(format_ip(IpAddr::V6(link_local), 12), "fe80::1%12");
        assert_eq!(AddressFamily::from_ip(v4), AddressFamily::Ipv4);
        assert_eq!(AddressFamily::from_ip(v6), AddressFamily::Ipv6);
    }

    #[test]
    fn basis_description_reflects_docker_status() {
        let running = DockerSnapshot::running(Some("desktop-linux".into()), vec![]);
        assert!(running.basis_description().contains("desktop-linux"));
        assert!(
            DockerSnapshot::unavailable(None, "x")
                .basis_description()
                .contains("unavailable")
        );
        assert!(
            DockerSnapshot::disabled()
                .basis_description()
                .contains("disabled")
        );
    }
}
