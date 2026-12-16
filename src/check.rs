use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::cli::ProtocolFilter;
use crate::model::{
    AddressFamily, DockerMapping, EntrySource, ExcludedPortRange, ExcludedPorts, PortEntry,
    Protocol, ScanResult, SocketState,
};

pub const POINT_IN_TIME_NOTE: &str = "A successful bind probe reflects only this point in time and does not reserve the port. \
     Another process can bind it immediately after the probe closes its socket.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BindAddress {
    pub ip: IpAddr,
    pub scope_id: u32,
}

impl BindAddress {
    pub fn new(ip: IpAddr, scope_id: u32) -> Self {
        Self { ip, scope_id }
    }

    pub fn family(self) -> AddressFamily {
        AddressFamily::from_ip(self.ip)
    }

    pub fn is_wildcard(self) -> bool {
        self.ip.is_unspecified()
    }
}

impl fmt::Display for BindAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(v4) => write!(f, "{v4}"),
            IpAddr::V6(v6) => {
                if self.scope_id != 0 {
                    write!(f, "{v6}%{}", self.scope_id)
                } else {
                    write!(f, "{v6}")
                }
            }
        }
    }
}

impl FromStr for BindAddress {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(
                "bind address cannot be empty; use an IP literal such as 127.0.0.1 or ::1".into(),
            );
        }
        let (ip_text, scope_text) = match trimmed.split_once('%') {
            Some((ip, scope)) => (ip, Some(scope)),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_text.parse().map_err(|_| {
            format!("invalid bind address '{input}': use an IPv4 or IPv6 literal such as 127.0.0.1, 0.0.0.0, ::1, or ::")
        })?;
        let scope_id = match scope_text {
            Some(scope) => {
                let value: u32 = scope.trim().parse().map_err(|_| {
                    format!("invalid IPv6 scope id '{scope}' in '{input}': expected a numeric interface index")
                })?;
                if ip.is_ipv4() {
                    return Err(format!(
                        "invalid bind address '{input}': scope ids are only valid for IPv6 link-local addresses"
                    ));
                }
                value
            }
            None => 0,
        };
        Ok(Self { ip, scope_id })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticStatus {
    Occupied,
    Excluded,
    BindableAtCheckTime,
    BindFailed,
    Unknown,
}

impl DiagnosticStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Occupied => "OCCUPIED",
            Self::Excluded => "EXCLUDED",
            Self::BindableAtCheckTime => "BINDABLE_AT_CHECK_TIME",
            Self::BindFailed => "BIND_FAILED",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub const fn severity(self) -> u8 {
        match self {
            Self::Occupied => 5,
            Self::Excluded => 4,
            Self::BindFailed => 3,
            Self::Unknown => 2,
            Self::BindableAtCheckTime => 1,
        }
    }
}

impl fmt::Display for DiagnosticStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    Bound,
    Failed { code: i32, message: String },
    Unsupported { code: Option<i32>, message: String },
    Unavailable { message: String },
}

impl ProbeOutcome {
    pub fn describe(&self) -> String {
        match self {
            Self::Bound => "bind probe succeeded; probe socket closed immediately".to_string(),
            Self::Failed { code, message } => {
                format!(
                    "bind probe failed with Winsock error {code} ({message}); probe socket closed"
                )
            }
            Self::Unsupported { code, message } => match code {
                Some(code) => {
                    format!("address family/protocol unsupported (Winsock error {code}: {message})")
                }
                None => format!("bind probe unsupported ({message})"),
            },
            Self::Unavailable { message } => format!("bind probe unavailable ({message})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictInfo {
    pub entry: PortEntry,
    pub relation: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlternativePort {
    pub port: u16,
    pub protocol: Protocol,
    pub address: BindAddress,
    pub status: DiagnosticStatus,
    pub checked_at: String,
}

#[derive(Debug, Clone)]
pub struct PortDiagnostic {
    pub port: u16,
    pub protocol: Protocol,
    pub address: BindAddress,
    pub status: DiagnosticStatus,
    pub status_detail: String,
    pub likely_cause: Option<String>,
    pub probe: ProbeOutcome,
    pub os_error: Option<(i32, String)>,
    pub excluded_range: Option<ExcludedPortRange>,
    pub excluded_query_error: Option<String>,
    pub conflicts: Vec<ConflictInfo>,
    pub cross_family_notes: Vec<PortEntry>,
    pub related_docker: Vec<DockerMapping>,
    pub analysis: Vec<String>,
    pub alternatives: Vec<AlternativePort>,
    pub alternatives_note: String,
    pub checked_at_display: String,
    pub checked_at_utc: String,
}

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub port: u16,
    pub requested_address: Option<BindAddress>,
    pub diagnostics: Vec<PortDiagnostic>,
    pub checked_at_display: String,
    pub checked_at_utc: String,
}

impl CheckReport {
    pub fn overall_status(&self) -> Option<DiagnosticStatus> {
        self.diagnostics
            .iter()
            .map(|diagnostic| diagnostic.status)
            .max_by_key(|status| status.severity())
    }
}

/// Classifies a probe result without confusing OS errors with proven conflicts.
pub fn classify(
    probe: &ProbeOutcome,
    has_existing_conflict: bool,
    excluded: Option<&ExcludedPortRange>,
) -> (DiagnosticStatus, &'static str) {
    match probe {
        ProbeOutcome::Bound => (
            DiagnosticStatus::BindableAtCheckTime,
            "bind probe succeeded at check time",
        ),
        ProbeOutcome::Failed { code, .. } => {
            if has_existing_conflict {
                (
                    DiagnosticStatus::Occupied,
                    "existing socket conflicts with the requested bind",
                )
            } else if *code == WSAEADDRINUSE {
                (
                    DiagnosticStatus::Occupied,
                    "bind probe reported address already in use (WSAEADDRINUSE)",
                )
            } else if *code == WSAEACCES && excluded.is_some() {
                (
                    DiagnosticStatus::Excluded,
                    "port is inside a Windows excluded range and the bind probe was denied (WSAEACCES)",
                )
            } else if *code == WSAEACCES {
                (
                    DiagnosticStatus::BindFailed,
                    "bind probe was denied (WSAEACCES); this is an access restriction, not a proven conflict",
                )
            } else if *code == WSAEADDRNOTAVAIL {
                (
                    DiagnosticStatus::BindFailed,
                    "requested address is not available on this host (WSAEADDRNOTAVAIL)",
                )
            } else if *code == WSAEAFNOSUPPORT || *code == WSAEPROTONOSUPPORT {
                (
                    DiagnosticStatus::Unknown,
                    "requested address family or protocol is not supported",
                )
            } else {
                (
                    DiagnosticStatus::BindFailed,
                    "bind probe failed with an operating-system error; this is not treated as a proven conflict",
                )
            }
        }
        ProbeOutcome::Unsupported { .. } => (
            DiagnosticStatus::Unknown,
            "address family or protocol is unsupported; no bind conclusion is possible",
        ),
        ProbeOutcome::Unavailable { .. } => {
            if has_existing_conflict {
                (
                    DiagnosticStatus::Occupied,
                    "existing socket conflicts with the requested bind",
                )
            } else {
                (
                    DiagnosticStatus::Unknown,
                    "bind probe could not be performed; availability is unknown",
                )
            }
        }
    }
}

/// Checks whether a Windows socket entry blocks a bind on the requested
/// address. Wildcards conflict with any specific address of the same family;
/// different specific addresses do not conflict. IPv4 and IPv6 stay separate.
pub fn conflict_relation(
    entry: &PortEntry,
    protocol: Protocol,
    port: u16,
    address: BindAddress,
) -> Option<&'static str> {
    if entry.source != EntrySource::Windows
        || entry.protocol != protocol
        || entry.local_port != port
    {
        return None;
    }
    let binding_state = match entry.protocol {
        Protocol::Tcp => matches!(entry.state, SocketState::Listening | SocketState::Bound),
        Protocol::Udp => matches!(entry.state, SocketState::Bound),
    };
    if !binding_state {
        return None;
    }
    if entry.address_family != address.family() {
        return None;
    }
    if entry.local_ip == address.ip {
        if address.is_wildcard() {
            Some("existing socket is bound to the same wildcard address")
        } else {
            Some("existing socket is bound to the exact requested address")
        }
    } else if entry.local_ip.is_unspecified() {
        Some("existing wildcard socket covers the requested specific address")
    } else if address.is_wildcard() {
        Some("requested wildcard covers an existing specific-address socket on the same family")
    } else {
        None
    }
}

fn find_conflicts(
    scan: &ScanResult,
    protocol: Protocol,
    port: u16,
    address: BindAddress,
) -> Vec<ConflictInfo> {
    scan.entries
        .iter()
        .filter_map(|entry| {
            conflict_relation(entry, protocol, port, address).map(|relation| ConflictInfo {
                entry: entry.clone(),
                relation,
            })
        })
        .collect()
}

fn cross_family_notes(
    scan: &ScanResult,
    protocol: Protocol,
    port: u16,
    address: BindAddress,
) -> Vec<PortEntry> {
    if !address.is_wildcard() {
        return Vec::new();
    }
    scan.entries
        .iter()
        .filter(|entry| {
            entry.source == EntrySource::Windows
                && entry.protocol == protocol
                && entry.local_port == port
                && entry.address_family != address.family()
                && matches!(entry.state, SocketState::Listening | SocketState::Bound)
        })
        .cloned()
        .collect()
}

fn related_docker(scan: &ScanResult, protocol: Protocol, port: u16) -> Vec<DockerMapping> {
    let mut mappings = Vec::new();
    for entry in &scan.entries {
        if entry.protocol != protocol || entry.local_port != port {
            continue;
        }
        for mapping in &entry.docker_mappings {
            if mapping.protocol == protocol
                && mapping.host_port == port
                && !mappings.contains(mapping)
            {
                mappings.push(mapping.clone());
            }
        }
    }
    mappings
}

pub fn diagnose_port(
    scan: &ScanResult,
    port: u16,
    protocol: Protocol,
    address: BindAddress,
    excluded_ranges: &ExcludedPorts,
) -> PortDiagnostic {
    let conflicts = find_conflicts(scan, protocol, port, address);
    let cross_family = cross_family_notes(scan, protocol, port, address);
    let docker = related_docker(scan, protocol, port);
    let excluded_range = excluded_ranges
        .find(address.family(), protocol, port)
        .cloned();
    let excluded_query_error = excluded_ranges
        .query_error(address.family(), protocol)
        .map(str::to_string);
    let probe = probe_bind(address, port, protocol);
    let (status, detail) = classify(&probe, !conflicts.is_empty(), excluded_range.as_ref());
    let os_error = match &probe {
        ProbeOutcome::Failed { code, message } => Some((*code, message.clone())),
        ProbeOutcome::Unsupported { code, message } => code.map(|value| (value, message.clone())),
        _ => None,
    };
    let likely_cause = likely_cause(status, &conflicts, &probe, excluded_range.as_ref());
    let analysis = build_analysis(
        port,
        protocol,
        address,
        &conflicts,
        &cross_family,
        &docker,
        excluded_range.as_ref(),
        excluded_query_error.as_deref(),
        &probe,
    );

    let (alternatives, alternatives_note) = if status == DiagnosticStatus::BindableAtCheckTime {
        (
            Vec::new(),
            "No alternative port is needed for this protocol, family, and address at this time."
                .to_string(),
        )
    } else {
        find_alternatives(
            scan,
            port,
            protocol,
            address,
            excluded_ranges,
            &scan.system.generated_at_display,
        )
    };

    PortDiagnostic {
        port,
        protocol,
        address,
        status,
        status_detail: detail.to_string(),
        likely_cause,
        probe,
        os_error,
        excluded_range,
        excluded_query_error,
        conflicts,
        cross_family_notes: cross_family,
        related_docker: docker,
        analysis,
        alternatives,
        alternatives_note,
        checked_at_display: scan.system.generated_at_display.clone(),
        checked_at_utc: scan.system.timestamp_utc(),
    }
}

fn likely_cause(
    status: DiagnosticStatus,
    conflicts: &[ConflictInfo],
    probe: &ProbeOutcome,
    excluded: Option<&ExcludedPortRange>,
) -> Option<String> {
    match status {
        DiagnosticStatus::Occupied => {
            if let Some(conflict) = conflicts.first() {
                let owner = conflict
                    .entry
                    .process_name
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        conflict
                            .entry
                            .pid
                            .map_or_else(|| "unknown process".to_string(), |pid| format!("PID {pid}"))
                    });
                Some(format!(
                    "Existing {} socket {} is owned by {}; {}.",
                    conflict.entry.protocol,
                    conflict.entry.local_endpoint(),
                    owner,
                    conflict.relation
                ))
            } else {
                Some(
                    "The bind probe reported the address in use, but no matching Windows socket was present in this snapshot; the socket table may have changed between reads or be restricted."
                        .to_string(),
                )
            }
        }
        DiagnosticStatus::Excluded => excluded.map(|range| {
            format!(
                "Windows lists {} {} as an excluded range; the bind probe was denied with WSAEACCES.",
                range.compact(),
                match range.protocol {
                    Protocol::Tcp => "TCP",
                    Protocol::Udp => "UDP",
                }
            )
        }),
        DiagnosticStatus::BindFailed => match probe {
            ProbeOutcome::Failed { code, .. } if *code == WSAEACCES => Some(
                "Windows denied the bind with WSAEACCES; this can be a permission or policy restriction and is not proof that another socket owns the port."
                    .to_string(),
            ),
            ProbeOutcome::Failed { code, .. } if *code == WSAEADDRNOTAVAIL => Some(
                "The requested address is not assigned to this host or cannot be used as a local bind address."
                    .to_string(),
            ),
            _ => None,
        },
        DiagnosticStatus::BindableAtCheckTime => {
            if excluded.is_some() {
                Some(
                    "The bind probe succeeded even though Windows reports an excluded range for this port; excluded ranges are diagnostic facts and do not guarantee unavailability for every socket configuration."
                        .to_string(),
                )
            } else {
                Some("No conflicting Windows socket was found and the bind probe succeeded.".to_string())
            }
        }
        DiagnosticStatus::Unknown => Some(
            "The bind probe could not produce a conclusive result; the port is not classified as occupied."
                .to_string(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_analysis(
    port: u16,
    protocol: Protocol,
    address: BindAddress,
    conflicts: &[ConflictInfo],
    cross_family: &[PortEntry],
    docker: &[DockerMapping],
    excluded: Option<&ExcludedPortRange>,
    excluded_error: Option<&str>,
    probe: &ProbeOutcome,
) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "Requested bind: {} {}:{} ({})",
        protocol,
        address,
        port,
        address.family()
    ));
    if address.is_wildcard() {
        lines.push(
            "Requested address is a wildcard; it is not assigned to a single network interface."
                .to_string(),
        );
    }
    for conflict in conflicts {
        let process = conflict
            .entry
            .process_name
            .as_deref()
            .map_or_else(|| "unknown process".to_string(), str::to_string);
        lines.push(format!(
            "Existing socket {} {} {} PID {} ({}) - {}",
            conflict.entry.protocol,
            conflict.entry.local_endpoint(),
            conflict.entry.state,
            conflict
                .entry
                .pid
                .map_or_else(|| "-".to_string(), |pid| pid.to_string()),
            process,
            conflict.relation
        ));
    }
    if conflicts.is_empty() {
        lines.push("Existing Windows sockets: no binding conflict found for this protocol, family, and address.".to_string());
    }
    for entry in cross_family {
        lines.push(format!(
            "Other-family binding: {} {} {} exists; IPv4 and IPv6 were probed independently with IPV6_V6ONLY enabled.",
            entry.protocol,
            entry.local_endpoint(),
            entry.state
        ));
    }
    if let Some(range) = excluded {
        lines.push(format!(
            "Windows exclusion: {} {} {} is inside excluded range {} ({}).",
            range.family,
            range.protocol,
            port,
            range.compact(),
            if range.administered {
                "administered/statically reserved (*)"
            } else {
                "reported by Windows"
            }
        ));
    } else if let Some(error) = excluded_error {
        lines.push(format!(
            "Windows exclusion lookup failed for {} {}: {error}. Exclusion status is unknown.",
            address.family(),
            protocol
        ));
    } else {
        lines.push(format!(
            "Windows exclusion: no excluded range covers {} {} {}.",
            address.family(),
            protocol,
            port
        ));
    }
    lines.push(format!("Bind probe: {}", probe.describe()));
    for mapping in docker {
        lines.push(format!(
            "Docker mapping: {} publishes {}:{} -> {}/{} (context {}). Docker metadata is reported separately from Windows socket ownership.",
            mapping.container_name,
            mapping.host_ip,
            mapping.host_port,
            mapping.container_port,
            mapping.protocol.lower(),
            mapping.context.as_deref().unwrap_or("default")
        ));
    }
    lines
}

fn find_alternatives(
    scan: &ScanResult,
    port: u16,
    protocol: Protocol,
    address: BindAddress,
    excluded_ranges: &ExcludedPorts,
    checked_at: &str,
) -> (Vec<AlternativePort>, String) {
    const MAX_ALTERNATIVES: usize = 3;
    const MAX_ATTEMPTS: u16 = 64;
    let mut alternatives = Vec::new();
    let mut checked = 0u16;
    let mut candidate = port as u32 + 1;
    while candidate <= 65535 && checked < MAX_ATTEMPTS && alternatives.len() < MAX_ALTERNATIVES {
        let candidate_port = candidate as u16;
        candidate += 1;
        if excluded_ranges
            .find(address.family(), protocol, candidate_port)
            .is_some()
        {
            checked += 1;
            continue;
        }
        if scan.entries.iter().any(|entry| {
            entry.local_port == candidate_port
                && entry.protocol == protocol
                && (conflict_relation(entry, protocol, candidate_port, address).is_some()
                    || (entry.is_docker_only() && entry.address_family == address.family()))
        }) {
            checked += 1;
            continue;
        }
        checked += 1;
        if probe_bind(address, candidate_port, protocol) == ProbeOutcome::Bound {
            alternatives.push(AlternativePort {
                port: candidate_port,
                protocol,
                address,
                status: DiagnosticStatus::BindableAtCheckTime,
                checked_at: checked_at.to_string(),
            });
        }
    }
    let note = if alternatives.is_empty() {
        format!(
            "No verified alternative was found among up to {checked} nearby candidate port(s) above {port}; no unverified port is recommended."
        )
    } else {
        format!("Alternatives below were actually probed at {checked_at} and are not reservations:")
    };
    (alternatives, note)
}

pub fn check_port(
    scan: &ScanResult,
    port: u16,
    filter: ProtocolFilter,
    requested_address: Option<BindAddress>,
    excluded_ranges: &ExcludedPorts,
) -> CheckReport {
    let mut diagnostics = Vec::new();
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        if !filter.matches(protocol) {
            continue;
        }
        match requested_address {
            Some(address) => diagnostics.push(diagnose_port(
                scan,
                port,
                protocol,
                address,
                excluded_ranges,
            )),
            None => {
                for ip in [
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                ] {
                    diagnostics.push(diagnose_port(
                        scan,
                        port,
                        protocol,
                        BindAddress::new(ip, 0),
                        excluded_ranges,
                    ));
                }
            }
        }
    }
    CheckReport {
        port,
        requested_address,
        diagnostics,
        checked_at_display: scan.system.generated_at_display.clone(),
        checked_at_utc: scan.system.timestamp_utc(),
    }
}

pub const WSAEACCES: i32 = 10013;
pub const WSAEADDRINUSE: i32 = 10048;
pub const WSAEADDRNOTAVAIL: i32 = 10049;
pub const WSAEAFNOSUPPORT: i32 = 10047;
pub const WSAEPROTONOSUPPORT: i32 = 10043;

pub fn winsock_message(code: i32) -> String {
    match code {
        WSAEACCES => "access denied or port blocked by policy/exclusion".to_string(),
        WSAEADDRINUSE => "address already in use".to_string(),
        WSAEADDRNOTAVAIL => "requested address is not available on this host".to_string(),
        WSAEAFNOSUPPORT => "address family not supported".to_string(),
        WSAEPROTONOSUPPORT => "protocol not supported".to_string(),
        10055 => "temporary resource shortage (WSAENOBUFS)".to_string(),
        10022 => "invalid argument (WSAEINVAL)".to_string(),
        10060 => "connection timed out (WSAETIMEDOUT)".to_string(),
        _ => format!("Winsock error {code}"),
    }
}

#[cfg(windows)]
fn probe_with_winsock(address: BindAddress, port: u16, protocol: Protocol) -> ProbeOutcome {
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0_0, IN6_ADDR, INVALID_SOCKET, IPPROTO_IPV6,
        IPPROTO_TCP, IPPROTO_UDP, IPV6_V6ONLY, SOCK_DGRAM, SOCK_STREAM, SOCKADDR, SOCKADDR_IN,
        SOCKADDR_IN6, WSAGetLastError, bind, closesocket, setsockopt, socket,
    };

    let af = match address.ip {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let sock_type = match protocol {
        Protocol::Tcp => SOCK_STREAM,
        Protocol::Udp => SOCK_DGRAM,
    };
    let sock_proto = match protocol {
        Protocol::Tcp => IPPROTO_TCP,
        Protocol::Udp => IPPROTO_UDP,
    };
    // SAFETY: socket() has no pointer arguments; the returned handle is checked and closed below.
    let handle = unsafe { socket(af as i32, sock_type, sock_proto) };
    if handle == INVALID_SOCKET {
        // SAFETY: reads the thread-local Winsock error for the failed socket() call.
        let code = unsafe { WSAGetLastError() };
        return map_socket_error(code);
    }

    if matches!(address.ip, IpAddr::V6(_)) {
        let enabled: i32 = 1;
        // SAFETY: `enabled` is a valid i32 option buffer for IPV6_V6ONLY.
        let rc = unsafe {
            setsockopt(
                handle,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&enabled as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if rc != 0 {
            // SAFETY: reads the thread-local error before closing the socket.
            let code = unsafe { WSAGetLastError() };
            // SAFETY: closes the probe socket exactly once.
            unsafe {
                closesocket(handle);
            }
            return ProbeOutcome::Failed {
                code,
                message: winsock_message(code),
            };
        }
    }

    let bind_result = match address.ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let mut storage: SOCKADDR_IN = unsafe { std::mem::zeroed() };
            storage.sin_family = AF_INET;
            storage.sin_port = port.to_be();
            storage.sin_addr = IN_ADDR {
                S_un: windows_sys::Win32::Networking::WinSock::IN_ADDR_0 {
                    S_un_b: IN_ADDR_0_0 {
                        s_b1: octets[0],
                        s_b2: octets[1],
                        s_b3: octets[2],
                        s_b4: octets[3],
                    },
                },
            };
            // SAFETY: `storage` is a fully initialized SOCKADDR_IN and is cast to the
            // generic SOCKADDR pointer expected by bind() for the duration of the call.
            unsafe {
                bind(
                    handle,
                    (&storage as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                    std::mem::size_of::<SOCKADDR_IN>() as i32,
                )
            }
        }
        IpAddr::V6(v6) => {
            let mut storage: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
            storage.sin6_family = AF_INET6;
            storage.sin6_port = port.to_be();
            storage.sin6_addr = IN6_ADDR {
                u: windows_sys::Win32::Networking::WinSock::IN6_ADDR_0 { Byte: v6.octets() },
            };
            storage.Anonymous.sin6_scope_id = address.scope_id;
            // SAFETY: `storage` is a fully initialized SOCKADDR_IN6 and is cast to the
            // generic SOCKADDR pointer expected by bind() for the duration of the call.
            unsafe {
                bind(
                    handle,
                    (&storage as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
                    std::mem::size_of::<SOCKADDR_IN6>() as i32,
                )
            }
        }
    };

    let failure_code = if bind_result == 0 {
        None
    } else {
        // SAFETY: reads the thread-local error for the failed bind() call.
        Some(unsafe { WSAGetLastError() })
    };
    // SAFETY: closes the probe socket immediately on both success and failure; no reuse
    // options were enabled and the socket is never returned to the caller.
    unsafe {
        closesocket(handle);
    }

    match failure_code {
        None => ProbeOutcome::Bound,
        Some(code) => map_socket_error(code),
    }
}

fn map_socket_error(code: i32) -> ProbeOutcome {
    if code == WSAEAFNOSUPPORT || code == WSAEPROTONOSUPPORT {
        ProbeOutcome::Unsupported {
            code: Some(code),
            message: winsock_message(code),
        }
    } else if code == 10055 || code == 10022 {
        ProbeOutcome::Unavailable {
            message: winsock_message(code),
        }
    } else {
        ProbeOutcome::Failed {
            code,
            message: winsock_message(code),
        }
    }
}

#[cfg(windows)]
pub fn probe_bind(address: BindAddress, port: u16, protocol: Protocol) -> ProbeOutcome {
    use windows_sys::Win32::Networking::WinSock::{WSACleanup, WSADATA, WSAStartup};

    let mut data: WSADATA = unsafe { std::mem::zeroed() };
    // SAFETY: `data` is a valid writable WSADATA; WSAStartup initializes Winsock for this call.
    let startup = unsafe { WSAStartup(0x0202, &mut data) };
    if startup != 0 {
        return ProbeOutcome::Unavailable {
            message: format!("WSAStartup failed: {}", winsock_message(startup)),
        };
    }
    let outcome = probe_with_winsock(address, port, protocol);
    // SAFETY: balances the successful WSAStartup above after all probe sockets are closed.
    unsafe {
        WSACleanup();
    }
    outcome
}

#[cfg(not(windows))]
pub fn probe_bind(_address: BindAddress, _port: u16, _protocol: Protocol) -> ProbeOutcome {
    ProbeOutcome::Unavailable {
        message: UNSUPPORTED_PLATFORM_PROBE.to_string(),
    }
}

pub const UNSUPPORTED_PLATFORM_PROBE: &str =
    "bind probing requires Windows Winsock and is not available on this platform";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DockerSnapshot, PortEntry, ScanResult, SystemInfo};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn address(ip: &str) -> BindAddress {
        BindAddress::from_str(ip).unwrap()
    }

    fn entry(
        protocol: Protocol,
        ip: IpAddr,
        port: u16,
        state: SocketState,
        pid: u32,
        process: &str,
    ) -> PortEntry {
        PortEntry {
            protocol,
            address_family: AddressFamily::from_ip(ip),
            local_ip: ip,
            local_scope_id: 0,
            local_port: port,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state,
            pid: Some(pid),
            process_name: Some(process.to_string()),
            executable_path: None,
            docker_mappings: vec![],
            source: EntrySource::Windows,
        }
    }

    fn test_scan(entries: Vec<PortEntry>) -> ScanResult {
        ScanResult {
            system: SystemInfo {
                hostname: "TEST-PC".to_string(),
                operating_system: "Windows 11 Test".to_string(),
                generated_at: "2026-12-16T12:00:00+00:00".to_string(),
                generated_at_display: "2026-12-16 12:00:00 +00:00".to_string(),
                file_stamp: "20261216-120000".to_string(),
            },
            docker: DockerSnapshot::disabled(),
            entries,
            interfaces: vec![],
        }
    }

    #[test]
    fn parses_and_formats_bind_addresses() {
        assert_eq!(address("127.0.0.1").to_string(), "127.0.0.1");
        assert_eq!(address(" 0.0.0.0 ").to_string(), "0.0.0.0");
        assert_eq!(address("::1").to_string(), "::1");
        assert_eq!(address("fe80::1%12").to_string(), "fe80::1%12");
        assert_eq!(address("fe80::1%12").scope_id, 12);
        assert_eq!(address("0.0.0.0").family(), AddressFamily::Ipv4);
        assert_eq!(address("::").family(), AddressFamily::Ipv6);
        assert!(BindAddress::from_str("").is_err());
        assert!(BindAddress::from_str("localhost").is_err());
        assert!(BindAddress::from_str("127.0.0.1%1").is_err());
        assert!(BindAddress::from_str("fe80::1%abc").is_err());
    }

    #[test]
    fn classifies_probe_outcomes_without_confusing_errors_and_conflicts() {
        let bound = ProbeOutcome::Bound;
        let excluded = ExcludedPortRange {
            family: AddressFamily::Ipv4,
            protocol: Protocol::Tcp,
            start: 50000,
            end: 50059,
            administered: true,
        };
        assert_eq!(
            classify(&bound, false, None).0,
            DiagnosticStatus::BindableAtCheckTime
        );
        assert_eq!(
            classify(&bound, false, Some(&excluded)).0,
            DiagnosticStatus::BindableAtCheckTime,
            "a successful probe wins over exclusion information"
        );
        let in_use = ProbeOutcome::Failed {
            code: WSAEADDRINUSE,
            message: "in use".into(),
        };
        assert_eq!(classify(&in_use, false, None).0, DiagnosticStatus::Occupied);
        let denied = ProbeOutcome::Failed {
            code: WSAEACCES,
            message: "denied".into(),
        };
        assert_eq!(
            classify(&denied, false, Some(&excluded)).0,
            DiagnosticStatus::Excluded
        );
        assert_eq!(
            classify(&denied, false, None).0,
            DiagnosticStatus::BindFailed,
            "permission errors without exclusion are not conflicts"
        );
        let unavailable_address = ProbeOutcome::Failed {
            code: WSAEADDRNOTAVAIL,
            message: "not available".into(),
        };
        assert_eq!(
            classify(&unavailable_address, false, None).0,
            DiagnosticStatus::BindFailed
        );
        let unsupported = ProbeOutcome::Unsupported {
            code: Some(WSAEAFNOSUPPORT),
            message: "no af".into(),
        };
        assert_eq!(
            classify(&unsupported, false, None).0,
            DiagnosticStatus::Unknown
        );
        assert_eq!(
            classify(
                &ProbeOutcome::Unavailable {
                    message: "no winsock".into()
                },
                false,
                None
            )
            .0,
            DiagnosticStatus::Unknown
        );
        assert_eq!(
            classify(&denied, true, Some(&excluded)).0,
            DiagnosticStatus::Occupied,
            "a proven existing conflict still dominates an access error"
        );
    }

    #[test]
    fn detects_address_family_protocol_and_wildcard_conflicts() {
        let v4_any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let v4_loop = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6_any = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let wildcard_listener = entry(
            Protocol::Tcp,
            v4_any,
            5432,
            SocketState::Listening,
            10,
            "server.exe",
        );
        let specific_listener = entry(
            Protocol::Tcp,
            v4_loop,
            5432,
            SocketState::Listening,
            11,
            "server.exe",
        );
        let v6_listener = entry(
            Protocol::Tcp,
            v6_any,
            5432,
            SocketState::Listening,
            12,
            "server.exe",
        );
        let udp_socket = entry(
            Protocol::Udp,
            v4_loop,
            5432,
            SocketState::Bound,
            13,
            "resolver.exe",
        );

        // Wildcard existing socket covers specific requested addresses.
        assert!(
            conflict_relation(
                &wildcard_listener,
                Protocol::Tcp,
                5432,
                address("127.0.0.1")
            )
            .is_some()
        );
        assert!(
            conflict_relation(&wildcard_listener, Protocol::Tcp, 5432, address("0.0.0.0"))
                .is_some()
        );
        // Specific existing socket conflicts with wildcard and same-address requests.
        assert!(
            conflict_relation(&specific_listener, Protocol::Tcp, 5432, address("0.0.0.0"))
                .is_some()
        );
        assert!(
            conflict_relation(
                &specific_listener,
                Protocol::Tcp,
                5432,
                address("127.0.0.1")
            )
            .is_some()
        );
        // Different specific addresses on the same family do not conflict.
        assert!(
            conflict_relation(
                &specific_listener,
                Protocol::Tcp,
                5432,
                address("127.0.0.2")
            )
            .is_none()
        );
        // Families stay separate.
        assert!(
            conflict_relation(&v6_listener, Protocol::Tcp, 5432, address("127.0.0.1")).is_none()
        );
        assert!(
            conflict_relation(&wildcard_listener, Protocol::Tcp, 5432, address("::")).is_none()
        );
        assert!(conflict_relation(&v6_listener, Protocol::Tcp, 5432, address("::")).is_some());
        // Protocols stay separate.
        assert!(
            conflict_relation(&udp_socket, Protocol::Tcp, 5432, address("127.0.0.1")).is_none()
        );
        assert!(
            conflict_relation(&udp_socket, Protocol::Udp, 5432, address("127.0.0.1")).is_some()
        );
        // Non-listening TCP rows and other ports do not conflict.
        let established = entry(
            Protocol::Tcp,
            v4_loop,
            5432,
            SocketState::Established,
            14,
            "client.exe",
        );
        assert!(
            conflict_relation(&established, Protocol::Tcp, 5432, address("127.0.0.1")).is_none()
        );
        assert!(
            conflict_relation(
                &specific_listener,
                Protocol::Tcp,
                5433,
                address("127.0.0.1")
            )
            .is_none()
        );
    }

    #[test]
    fn docker_only_published_entries_are_not_proven_windows_conflicts() {
        let mut docker_entry = entry(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            5433,
            SocketState::Published,
            0,
            "",
        );
        docker_entry.pid = None;
        docker_entry.process_name = None;
        docker_entry.source = EntrySource::Docker;
        let scan = test_scan(vec![docker_entry]);
        let conflicts = find_conflicts(&scan, Protocol::Tcp, 5433, address("127.0.0.1"));
        assert!(conflicts.is_empty());
        assert!(find_conflicts(&scan, Protocol::Tcp, 5433, address("0.0.0.0")).is_empty());
    }

    #[test]
    fn report_overall_status_uses_highest_severity() {
        let bound = classify(&ProbeOutcome::Bound, false, None);
        let occupied = classify(
            &ProbeOutcome::Failed {
                code: WSAEADDRINUSE,
                message: "in use".into(),
            },
            false,
            None,
        );
        assert!(occupied.0.severity() > bound.0.severity());
        assert_eq!(DiagnosticStatus::Occupied.as_str(), "OCCUPIED");
        assert_eq!(DiagnosticStatus::Excluded.as_str(), "EXCLUDED");
        assert_eq!(
            DiagnosticStatus::BindableAtCheckTime.as_str(),
            "BINDABLE_AT_CHECK_TIME"
        );
        assert_eq!(DiagnosticStatus::BindFailed.as_str(), "BIND_FAILED");
        assert_eq!(DiagnosticStatus::Unknown.as_str(), "UNKNOWN");
    }

    #[test]
    fn diagnose_returns_consistent_shape_without_live_probe_dependency() {
        // Uses scan data only; classification is asserted through the pure helpers above.
        let scan = test_scan(vec![entry(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            5432,
            SocketState::Listening,
            42,
            "postgres.exe",
        )]);
        let excluded = ExcludedPorts::empty();
        let diagnostic = diagnose_port(&scan, 5432, Protocol::Tcp, address("127.0.0.1"), &excluded);
        assert_eq!(diagnostic.conflicts.len(), 1);
        assert_eq!(diagnostic.conflicts[0].entry.local_port, 5432);
        assert!(!diagnostic.analysis.is_empty());
        if !cfg!(windows) {
            assert_eq!(diagnostic.status, DiagnosticStatus::Occupied);
        }
    }
}
