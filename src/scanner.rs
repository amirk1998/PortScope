use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use crate::cli::ProtocolFilter;
use crate::docker;
use crate::error::AppError;
use crate::interfaces;
use crate::model::{
    AddressFamily, DockerMapping, DockerSnapshot, EntrySource, FreePortsReport, FreeSection,
    PortEntry, PortRange, ProcessInfo, Protocol, ScanResult, SocketEntry, SocketState, SystemInfo,
};
use crate::process;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub use_docker: bool,
    pub docker_context: Option<String>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            use_docker: true,
            docker_context: None,
        }
    }
}

pub fn scan(options: &ScanOptions) -> Result<ScanResult, AppError> {
    let docker = if options.use_docker {
        docker::collect_docker_snapshot(options.docker_context.as_deref())
    } else {
        DockerSnapshot::disabled()
    };
    scan_with_docker_snapshot(docker)
}

/// Performs socket, process, and interface discovery and correlates the result
/// with an already collected Docker snapshot. Watch mode uses this to poll
/// sockets without invoking the Docker CLI on every tick.
pub fn scan_with_docker_snapshot(docker: DockerSnapshot) -> Result<ScanResult, AppError> {
    let sockets = list_windows_sockets()?;

    let unique_pids: HashSet<u32> = sockets
        .iter()
        .map(|socket| socket.pid)
        .filter(|&pid| pid != 0)
        .collect();
    let processes = process::resolve_processes(&unique_pids);

    let mut entries = correlate(&sockets, &processes, &docker);
    sort_entries(&mut entries);
    let interfaces = interfaces::collect_interfaces().unwrap_or_default();

    Ok(ScanResult {
        system: SystemInfo::collect(),
        docker,
        entries,
        interfaces,
    })
}

pub fn filter_occupied(
    scan: &ScanResult,
    filter: ProtocolFilter,
    all_states: bool,
) -> Vec<&PortEntry> {
    scan.entries
        .iter()
        .filter(|entry| {
            filter.matches(entry.protocol)
                && (entry.is_docker_only()
                    || all_states
                    || matches!(entry.state, SocketState::Listening | SocketState::Bound))
        })
        .collect()
}

pub fn filter_port(scan: &ScanResult, port: u16, filter: ProtocolFilter) -> Vec<&PortEntry> {
    scan.entries
        .iter()
        .filter(|entry| entry.local_port == port && filter.matches(entry.protocol))
        .collect()
}

pub fn build_free_report(
    scan: &ScanResult,
    range: PortRange,
    filter: ProtocolFilter,
) -> FreePortsReport {
    let mut occupied_tcp = HashSet::new();
    let mut occupied_udp = HashSet::new();

    for entry in &scan.entries {
        if entry.local_port == 0 {
            continue;
        }
        match entry.protocol {
            Protocol::Tcp => {
                occupied_tcp.insert(entry.local_port);
            }
            Protocol::Udp => {
                occupied_udp.insert(entry.local_port);
            }
        }
    }

    let mut sections = Vec::new();
    if filter.matches(Protocol::Tcp) {
        let ranges = available_ranges(range, &occupied_tcp);
        let free_port_count = ranges.iter().map(|item| item.port_count()).sum();
        sections.push(FreeSection {
            protocol: Protocol::Tcp,
            ranges,
            free_port_count,
        });
    }
    if filter.matches(Protocol::Udp) {
        let ranges = available_ranges(range, &occupied_udp);
        let free_port_count = ranges.iter().map(|item| item.port_count()).sum();
        sections.push(FreeSection {
            protocol: Protocol::Udp,
            ranges,
            free_port_count,
        });
    }

    FreePortsReport {
        requested_range: range,
        sections,
    }
}

pub fn available_ranges(range: PortRange, occupied: &HashSet<u16>) -> Vec<PortRange> {
    let mut ranges = Vec::new();
    let mut current_start: Option<u16> = None;
    let mut current_end: u16 = 0;

    for raw_port in range.start as u32..=range.end as u32 {
        let port = raw_port as u16;
        if occupied.contains(&port) {
            if let Some(start) = current_start.take() {
                ranges.push(PortRange {
                    start,
                    end: current_end,
                });
            }
        } else if current_start.is_none() {
            current_start = Some(port);
            current_end = port;
        } else {
            current_end = port;
        }
    }
    if let Some(start) = current_start {
        ranges.push(PortRange {
            start,
            end: current_end,
        });
    }
    ranges
}

/// Correlates Windows socket rows with Docker-published mappings.
///
/// Mappings that match a socket enrich it; unmatched mappings remain visible
/// as `PUBLISHED` entries sourced from Docker.
pub fn correlate(
    sockets: &[SocketEntry],
    processes: &HashMap<u32, ProcessInfo>,
    docker: &DockerSnapshot,
) -> Vec<PortEntry> {
    let mappings = &docker.mappings;
    let mut matched = vec![false; mappings.len()];
    let mut entries = Vec::with_capacity(sockets.len());

    for socket in sockets {
        let selected = select_mapping_indices(socket, mappings);
        let mut docker_mappings = Vec::with_capacity(selected.len());
        for index in selected {
            matched[index] = true;
            docker_mappings.push(mappings[index].clone());
        }

        let process = (socket.pid != 0)
            .then(|| processes.get(&socket.pid))
            .flatten();

        entries.push(PortEntry {
            protocol: socket.protocol,
            address_family: socket.address_family,
            local_ip: socket.local_ip,
            local_scope_id: socket.local_scope_id,
            local_port: socket.local_port,
            remote_ip: socket.remote_ip,
            remote_scope_id: socket.remote_scope_id,
            remote_port: socket.remote_port,
            state: socket.state,
            pid: (socket.pid != 0).then_some(socket.pid),
            process_name: process.and_then(|info| info.name.clone()),
            executable_path: process.and_then(|info| info.executable_path.clone()),
            docker_mappings,
            source: EntrySource::Windows,
        });
    }

    let mut unmatched: BTreeMap<(Protocol, IpAddr, u16), Vec<DockerMapping>> = BTreeMap::new();
    for (index, mapping) in mappings.iter().enumerate() {
        if matched[index] {
            continue;
        }
        unmatched
            .entry((mapping.protocol, mapping.host_ip, mapping.host_port))
            .or_default()
            .push(mapping.clone());
    }

    for ((protocol, host_ip, host_port), group) in unmatched {
        entries.push(PortEntry {
            protocol,
            address_family: AddressFamily::from_ip(host_ip),
            local_ip: host_ip,
            local_scope_id: 0,
            local_port: host_port,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state: SocketState::Published,
            pid: None,
            process_name: None,
            executable_path: None,
            docker_mappings: group,
            source: EntrySource::Docker,
        });
    }

    entries
}

fn mapping_match_rank(mapping: &DockerMapping, socket: &SocketEntry) -> Option<u8> {
    if mapping.protocol != socket.protocol || mapping.host_port != socket.local_port {
        return None;
    }
    if mapping.host_ip == socket.local_ip {
        return Some(0);
    }
    match (mapping.host_ip, socket.local_ip) {
        (IpAddr::V4(mapping_ip), IpAddr::V4(_)) if mapping_ip.is_unspecified() => Some(1),
        (IpAddr::V6(mapping_ip), IpAddr::V6(_)) if mapping_ip.is_unspecified() => Some(1),
        (IpAddr::V4(_), IpAddr::V4(socket_ip)) if socket_ip.is_unspecified() => Some(2),
        (IpAddr::V6(_), IpAddr::V6(socket_ip)) if socket_ip.is_unspecified() => Some(2),
        _ => None,
    }
}

fn select_mapping_indices(socket: &SocketEntry, mappings: &[DockerMapping]) -> Vec<usize> {
    let mut best_rank = u8::MAX;
    let mut selected = Vec::new();
    for (index, mapping) in mappings.iter().enumerate() {
        let Some(rank) = mapping_match_rank(mapping, socket) else {
            continue;
        };
        if rank < best_rank {
            best_rank = rank;
            selected.clear();
            selected.push(index);
        } else if rank == best_rank {
            selected.push(index);
        }
    }
    selected
}

pub fn sort_entries(entries: &mut [PortEntry]) {
    entries.sort_by(|left, right| {
        left.protocol
            .cmp(&right.protocol)
            .then(left.local_port.cmp(&right.local_port))
            .then(left.local_ip.cmp(&right.local_ip))
            .then(left.state.label().cmp(&right.state.label()))
            .then(left.pid.cmp(&right.pid))
            .then(left.source.as_str().cmp(right.source.as_str()))
    });
}

#[cfg(windows)]
pub fn list_windows_sockets() -> Result<Vec<SocketEntry>, AppError> {
    let mut sockets = Vec::new();
    sockets.extend(query_tcp_v4()?);
    if let Some(entries) = optional_ipv6_table(query_tcp_v6())? {
        sockets.extend(entries);
    }
    sockets.extend(query_udp_v4()?);
    if let Some(entries) = optional_ipv6_table(query_udp_v6())? {
        sockets.extend(entries);
    }
    Ok(sockets)
}

#[cfg(not(windows))]
pub fn list_windows_sockets() -> Result<Vec<SocketEntry>, AppError> {
    Err(AppError::message(
        "socket inspection is only supported on Windows",
    ))
}

#[cfg(windows)]
fn optional_ipv6_table(
    result: Result<Vec<SocketEntry>, AppError>,
) -> Result<Option<Vec<SocketEntry>>, AppError> {
    const ERROR_NOT_SUPPORTED: u32 = 50;
    match result {
        Ok(entries) => Ok(Some(entries)),
        // IPv6 can be disabled on the host; IPv4 inspection still works.
        Err(AppError::Windows { code, .. }) if code == ERROR_NOT_SUPPORTED => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    use crate::error::AppError;
    use crate::model::{AddressFamily, Protocol, SocketEntry, SocketState};

    const ERROR_SUCCESS: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    fn fetch_tcp_table(address_family: u32) -> Result<Vec<u32>, AppError> {
        let mut size: u32 = 0;
        let initial = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                address_family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if initial != ERROR_INSUFFICIENT_BUFFER && initial != ERROR_SUCCESS {
            return Err(AppError::windows("GetExtendedTcpTable", initial));
        }

        for _ in 0..4 {
            let words = (size as usize).div_ceil(4).max(1);
            let mut buffer = vec![0u32; words];
            let mut bytes = (buffer.len() * 4) as u32;
            let status = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast::<c_void>(),
                    &mut bytes,
                    0,
                    address_family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if status == ERROR_SUCCESS {
                return Ok(buffer);
            }
            if status != ERROR_INSUFFICIENT_BUFFER {
                return Err(AppError::windows("GetExtendedTcpTable", status));
            }
            size = bytes;
        }
        Err(AppError::message(
            "GetExtendedTcpTable table size kept changing between calls",
        ))
    }

    fn fetch_udp_table(address_family: u32) -> Result<Vec<u32>, AppError> {
        let mut size: u32 = 0;
        let initial = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                address_family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if initial != ERROR_INSUFFICIENT_BUFFER && initial != ERROR_SUCCESS {
            return Err(AppError::windows("GetExtendedUdpTable", initial));
        }

        for _ in 0..4 {
            let words = (size as usize).div_ceil(4).max(1);
            let mut buffer = vec![0u32; words];
            let mut bytes = (buffer.len() * 4) as u32;
            let status = unsafe {
                GetExtendedUdpTable(
                    buffer.as_mut_ptr().cast::<c_void>(),
                    &mut bytes,
                    0,
                    address_family,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if status == ERROR_SUCCESS {
                return Ok(buffer);
            }
            if status != ERROR_INSUFFICIENT_BUFFER {
                return Err(AppError::windows("GetExtendedUdpTable", status));
            }
            size = bytes;
        }
        Err(AppError::message(
            "GetExtendedUdpTable table size kept changing between calls",
        ))
    }

    fn has_capacity(words: &[u32], count: usize, row_size: usize) -> bool {
        count
            .checked_mul(row_size)
            .and_then(|rows_bytes| 4usize.checked_add(rows_bytes))
            .is_some_and(|needed| needed <= words.len() * 4)
    }

    fn decode_port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    pub(super) fn query_tcp_v4() -> Result<Vec<SocketEntry>, AppError> {
        let buffer = fetch_tcp_table(AF_INET as u32)?;
        let table = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let count = unsafe { (*table).dwNumEntries as usize };
        if !has_capacity(&buffer, count, size_of::<MIB_TCPROW_OWNER_PID>()) {
            return Err(AppError::message(
                "GetExtendedTcpTable returned an inconsistent IPv4 table size",
            ));
        }
        let rows = unsafe { std::ptr::addr_of!((*table).table).cast::<MIB_TCPROW_OWNER_PID>() };
        let mut sockets = Vec::with_capacity(count);

        for index in 0..count {
            let row = unsafe { rows.add(index).read_unaligned() };
            let local_port = decode_port(row.dwLocalPort);
            if local_port == 0 {
                continue;
            }
            let remote_port = decode_port(row.dwRemotePort);
            let has_remote = remote_port != 0;
            sockets.push(SocketEntry {
                protocol: Protocol::Tcp,
                address_family: AddressFamily::Ipv4,
                local_ip: IpAddr::V4(Ipv4Addr::from(u32::from_be(row.dwLocalAddr))),
                local_scope_id: 0,
                local_port,
                remote_ip: has_remote
                    .then(|| IpAddr::V4(Ipv4Addr::from(u32::from_be(row.dwRemoteAddr)))),
                remote_scope_id: 0,
                remote_port: has_remote.then_some(remote_port),
                state: SocketState::from_mib_tcp_state(row.dwState),
                pid: row.dwOwningPid,
            });
        }
        Ok(sockets)
    }

    pub(super) fn query_tcp_v6() -> Result<Vec<SocketEntry>, AppError> {
        let buffer = fetch_tcp_table(AF_INET6 as u32)?;
        let table = buffer.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
        let count = unsafe { (*table).dwNumEntries as usize };
        if !has_capacity(&buffer, count, size_of::<MIB_TCP6ROW_OWNER_PID>()) {
            return Err(AppError::message(
                "GetExtendedTcpTable returned an inconsistent IPv6 table size",
            ));
        }
        let rows = unsafe { std::ptr::addr_of!((*table).table).cast::<MIB_TCP6ROW_OWNER_PID>() };
        let mut sockets = Vec::with_capacity(count);

        for index in 0..count {
            let row = unsafe { rows.add(index).read_unaligned() };
            let local_port = decode_port(row.dwLocalPort);
            if local_port == 0 {
                continue;
            }
            let remote_port = decode_port(row.dwRemotePort);
            let has_remote = remote_port != 0;
            sockets.push(SocketEntry {
                protocol: Protocol::Tcp,
                address_family: AddressFamily::Ipv6,
                local_ip: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_scope_id: row.dwLocalScopeId,
                local_port,
                remote_ip: has_remote.then(|| IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr))),
                remote_scope_id: row.dwRemoteScopeId,
                remote_port: has_remote.then_some(remote_port),
                state: SocketState::from_mib_tcp_state(row.dwState),
                pid: row.dwOwningPid,
            });
        }
        Ok(sockets)
    }

    pub(super) fn query_udp_v4() -> Result<Vec<SocketEntry>, AppError> {
        let buffer = fetch_udp_table(AF_INET as u32)?;
        let table = buffer.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
        let count = unsafe { (*table).dwNumEntries as usize };
        if !has_capacity(&buffer, count, size_of::<MIB_UDPROW_OWNER_PID>()) {
            return Err(AppError::message(
                "GetExtendedUdpTable returned an inconsistent IPv4 table size",
            ));
        }
        let rows = unsafe { std::ptr::addr_of!((*table).table).cast::<MIB_UDPROW_OWNER_PID>() };
        let mut sockets = Vec::with_capacity(count);

        for index in 0..count {
            let row = unsafe { rows.add(index).read_unaligned() };
            let local_port = decode_port(row.dwLocalPort);
            if local_port == 0 {
                continue;
            }
            sockets.push(SocketEntry {
                protocol: Protocol::Udp,
                address_family: AddressFamily::Ipv4,
                local_ip: IpAddr::V4(Ipv4Addr::from(u32::from_be(row.dwLocalAddr))),
                local_scope_id: 0,
                local_port,
                remote_ip: None,
                remote_scope_id: 0,
                remote_port: None,
                state: SocketState::Bound,
                pid: row.dwOwningPid,
            });
        }
        Ok(sockets)
    }

    pub(super) fn query_udp_v6() -> Result<Vec<SocketEntry>, AppError> {
        let buffer = fetch_udp_table(AF_INET6 as u32)?;
        let table = buffer.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>();
        let count = unsafe { (*table).dwNumEntries as usize };
        if !has_capacity(&buffer, count, size_of::<MIB_UDP6ROW_OWNER_PID>()) {
            return Err(AppError::message(
                "GetExtendedUdpTable returned an inconsistent IPv6 table size",
            ));
        }
        let rows = unsafe { std::ptr::addr_of!((*table).table).cast::<MIB_UDP6ROW_OWNER_PID>() };
        let mut sockets = Vec::with_capacity(count);

        for index in 0..count {
            let row = unsafe { rows.add(index).read_unaligned() };
            let local_port = decode_port(row.dwLocalPort);
            if local_port == 0 {
                continue;
            }
            sockets.push(SocketEntry {
                protocol: Protocol::Udp,
                address_family: AddressFamily::Ipv6,
                local_ip: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_scope_id: row.dwLocalScopeId,
                local_port,
                remote_ip: None,
                remote_scope_id: 0,
                remote_port: None,
                state: SocketState::Bound,
                pid: row.dwOwningPid,
            });
        }
        Ok(sockets)
    }
}

#[cfg(windows)]
use win::{query_tcp_v4, query_tcp_v6, query_udp_v4, query_udp_v6};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn socket(
        protocol: Protocol,
        local_ip: IpAddr,
        local_port: u16,
        state: SocketState,
        pid: u32,
    ) -> SocketEntry {
        SocketEntry {
            protocol,
            address_family: AddressFamily::from_ip(local_ip),
            local_ip,
            local_scope_id: 0,
            local_port,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state,
            pid,
        }
    }

    fn mapping(
        protocol: Protocol,
        host_ip: IpAddr,
        host_port: u16,
        container_port: u16,
        name: &str,
    ) -> DockerMapping {
        DockerMapping {
            context: Some("kiri".to_string()),
            container_name: name.to_string(),
            container_id: format!("{name}-id-1234567890"),
            image: "postgres:18.7".to_string(),
            container_status: None,
            container_ip: None,
            compose_project: None,
            compose_service: None,
            compose_working_dir: None,
            host_ip,
            host_port,
            container_port,
            protocol,
        }
    }

    fn system_info() -> SystemInfo {
        SystemInfo {
            hostname: "TEST-PC".to_string(),
            operating_system: "Windows 11 Test".to_string(),
            generated_at: "2026-12-16T12:00:00+00:00".to_string(),
            generated_at_display: "2026-12-16 12:00:00 +00:00".to_string(),
            file_stamp: "20261216-120000".to_string(),
        }
    }

    #[test]
    fn available_ranges_compacts_holes_and_boundaries() {
        let occupied: HashSet<u16> = [3000, 3100, 5000].into_iter().collect();
        let ranges = available_ranges(
            PortRange {
                start: 3000,
                end: 5000,
            },
            &occupied,
        );
        assert_eq!(
            ranges,
            vec![
                PortRange {
                    start: 3001,
                    end: 3099
                },
                PortRange {
                    start: 3101,
                    end: 4999
                },
            ]
        );

        let occupied: HashSet<u16> = [1, 3].into_iter().collect();
        let ranges = available_ranges(PortRange { start: 1, end: 4 }, &occupied);
        assert_eq!(
            ranges,
            vec![
                PortRange { start: 2, end: 2 },
                PortRange { start: 4, end: 4 }
            ]
        );

        let occupied: HashSet<u16> = (1..=65535).collect();
        assert!(
            available_ranges(
                PortRange {
                    start: 1,
                    end: 65535
                },
                &occupied
            )
            .is_empty()
        );

        let empty = HashSet::new();
        assert_eq!(
            available_ranges(
                PortRange {
                    start: 65534,
                    end: 65535
                },
                &empty
            ),
            vec![PortRange {
                start: 65534,
                end: 65535
            }]
        );
    }

    #[test]
    fn available_ranges_reproduces_documented_example() {
        let occupied: HashSet<u16> = [3100, 5000].into_iter().collect();
        let ranges = available_ranges(
            PortRange {
                start: 3000,
                end: 65535,
            },
            &occupied,
        );
        let compact: Vec<String> = ranges.iter().map(|range| range.compact()).collect();
        assert_eq!(compact, vec!["3000-3099", "3101-4999", "5001-65535"]);
    }

    #[test]
    fn correlates_exact_docker_mapping_with_socket() {
        let sockets = vec![socket(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            5433,
            SocketState::Listening,
            12480,
        )];
        let mappings = vec![mapping(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            5433,
            5432,
            "postgres18-dev",
        )];
        let docker = DockerSnapshot::running(Some("kiri".into()), mappings);
        let entries = correlate(&sockets, &HashMap::new(), &docker);

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].source, EntrySource::Windows);
        assert_eq!(entries[0].state, SocketState::Listening);
        assert_eq!(entries[0].docker_mappings.len(), 1);
        assert_eq!(
            entries[0].docker_mappings[0].container_name,
            "postgres18-dev"
        );
        assert_eq!(entries[0].docker_mappings[0].container_port, 5432);
    }

    #[test]
    fn correlates_wildcard_mappings_per_address_family() {
        let sockets = vec![
            socket(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                3333,
                SocketState::Listening,
                100,
            ),
            socket(
                Protocol::Tcp,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                3333,
                SocketState::Listening,
                100,
            ),
        ];
        let mappings = vec![
            mapping(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                3333,
                80,
                "drawdb-app",
            ),
            mapping(
                Protocol::Tcp,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                3333,
                80,
                "drawdb-app",
            ),
        ];
        let docker = DockerSnapshot::running(Some("kiri".into()), mappings);
        let entries = correlate(&sockets, &HashMap::new(), &docker);

        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0].docker_mappings[0].host_ip,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            entries[1].docker_mappings[0].host_ip,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );
        assert!(entries.iter().all(|entry| !entry.is_docker_only()));
    }

    #[test]
    fn unmatched_docker_mappings_become_published_entries_and_are_grouped() {
        let sockets = vec![socket(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            5432,
            SocketState::Listening,
            8768,
        )];
        let mappings = vec![
            mapping(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                5433,
                5432,
                "postgres18-dev",
            ),
            mapping(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                5433,
                5433,
                "second-container",
            ),
        ];
        let docker = DockerSnapshot::running(Some("kiri".into()), mappings);
        let entries = correlate(&sockets, &HashMap::new(), &docker);

        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].local_port, 5432);
        assert!(entries[0].docker_mappings.is_empty());

        let published = &entries[1];
        assert!(published.is_docker_only());
        assert_eq!(published.state, SocketState::Published);
        assert_eq!(published.pid, None);
        assert_eq!(published.local_port, 5433);
        assert_eq!(published.docker_mappings.len(), 2);
        assert_eq!(
            published.docker_mappings[1].container_name,
            "second-container"
        );
    }

    #[test]
    fn protocol_and_port_must_both_match() {
        let sockets = vec![socket(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            5353,
            SocketState::Listening,
            50,
        )];
        let mapping_udp = mapping(
            Protocol::Udp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            5353,
            53,
            "dns",
        );
        let docker = DockerSnapshot::running(None, vec![mapping_udp]);
        let entries = correlate(&sockets, &HashMap::new(), &docker);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].docker_mappings.is_empty());
        assert!(entries[1].is_docker_only());
        assert_eq!(entries[1].protocol, Protocol::Udp);
    }

    #[test]
    fn exact_mapping_wins_over_socket_wildcard_mapping() {
        let sockets = vec![socket(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            8080,
            SocketState::Listening,
            10,
        )];
        let mappings = vec![
            mapping(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                8080,
                80,
                "specific",
            ),
            mapping(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                8080,
                81,
                "wildcard",
            ),
        ];
        let docker = DockerSnapshot::running(None, mappings);
        let entries = correlate(&sockets, &HashMap::new(), &docker);
        let socket_entries: Vec<&PortEntry> = entries
            .iter()
            .filter(|entry| !entry.is_docker_only())
            .collect();
        assert_eq!(socket_entries.len(), 1);
        assert_eq!(socket_entries[0].docker_mappings.len(), 1);
        assert_eq!(
            socket_entries[0].docker_mappings[0].container_name,
            "specific"
        );
        assert!(
            entries.iter().any(|entry| entry.is_docker_only()
                && entry.docker_mappings[0].container_name == "wildcard")
        );
    }

    #[test]
    fn attaches_process_metadata_to_socket_entries() {
        let sockets = vec![socket(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            8080,
            SocketState::Listening,
            4242,
        )];
        let processes = HashMap::from([(
            4242,
            ProcessInfo {
                name: Some("java.exe".into()),
                executable_path: Some(r"C:\Java\bin\java.exe".into()),
            },
        )]);
        let entries = correlate(&sockets, &processes, &DockerSnapshot::disabled());
        assert_eq!(entries[0].pid, Some(4242));
        assert_eq!(entries[0].process_name.as_deref(), Some("java.exe"));
        assert_eq!(
            entries[0].executable_path.as_deref(),
            Some(r"C:\Java\bin\java.exe")
        );
    }

    #[test]
    fn overview_filter_excludes_ephemeral_tcp_but_detailed_includes_it() {
        let scan = ScanResult {
            system: system_info(),
            docker: DockerSnapshot::running(Some("kiri".into()), vec![]),
            entries: vec![
                PortEntry {
                    protocol: Protocol::Tcp,
                    address_family: AddressFamily::Ipv4,
                    local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    local_scope_id: 0,
                    local_port: 8080,
                    remote_ip: None,
                    remote_scope_id: 0,
                    remote_port: None,
                    state: SocketState::Listening,
                    pid: Some(10),
                    process_name: Some("server.exe".into()),
                    executable_path: None,
                    docker_mappings: vec![],
                    source: EntrySource::Windows,
                },
                PortEntry {
                    protocol: Protocol::Tcp,
                    address_family: AddressFamily::Ipv4,
                    local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    local_scope_id: 0,
                    local_port: 50000,
                    remote_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                    remote_scope_id: 0,
                    remote_port: Some(443),
                    state: SocketState::Established,
                    pid: Some(20),
                    process_name: Some("browser.exe".into()),
                    executable_path: None,
                    docker_mappings: vec![],
                    source: EntrySource::Windows,
                },
                PortEntry {
                    protocol: Protocol::Tcp,
                    address_family: AddressFamily::Ipv4,
                    local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    local_scope_id: 0,
                    local_port: 5433,
                    remote_ip: None,
                    remote_scope_id: 0,
                    remote_port: None,
                    state: SocketState::Published,
                    pid: None,
                    process_name: None,
                    executable_path: None,
                    docker_mappings: vec![mapping(
                        Protocol::Tcp,
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        5433,
                        5432,
                        "postgres18-dev",
                    )],
                    source: EntrySource::Docker,
                },
            ],
            interfaces: vec![],
        };

        let overview = filter_occupied(&scan, ProtocolFilter::Both, false);
        assert_eq!(overview.len(), 2);
        assert!(overview.iter().all(|entry| entry.local_port != 50000));

        let detailed = filter_occupied(&scan, ProtocolFilter::Both, true);
        assert_eq!(detailed.len(), 3);

        let tcp_only = filter_port(&scan, 50000, ProtocolFilter::Both);
        assert_eq!(tcp_only.len(), 1);
        assert_eq!(tcp_only[0].state, SocketState::Established);
    }

    #[test]
    fn free_report_uses_all_states_and_docker_published_ports() {
        let make_entry = |protocol, port, state, source| PortEntry {
            protocol,
            address_family: AddressFamily::Ipv4,
            local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_scope_id: 0,
            local_port: port,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state,
            pid: Some(1),
            process_name: None,
            executable_path: None,
            docker_mappings: vec![],
            source,
        };
        let scan = ScanResult {
            system: system_info(),
            docker: DockerSnapshot::running(Some("kiri".into()), vec![]),
            entries: vec![
                make_entry(
                    Protocol::Tcp,
                    3002,
                    SocketState::Listening,
                    EntrySource::Windows,
                ),
                make_entry(
                    Protocol::Tcp,
                    3004,
                    SocketState::TimeWait,
                    EntrySource::Windows,
                ),
                make_entry(
                    Protocol::Tcp,
                    3006,
                    SocketState::Published,
                    EntrySource::Docker,
                ),
                make_entry(
                    Protocol::Udp,
                    3002,
                    SocketState::Bound,
                    EntrySource::Windows,
                ),
            ],
            interfaces: vec![],
        };
        let range = PortRange {
            start: 3000,
            end: 3008,
        };
        let report = build_free_report(&scan, range, ProtocolFilter::Both);
        assert_eq!(report.sections.len(), 2);

        let tcp = &report.sections[0];
        assert_eq!(tcp.protocol, Protocol::Tcp);
        let compact: Vec<String> = tcp.ranges.iter().map(|item| item.compact()).collect();
        assert_eq!(compact, vec!["3000-3001", "3003", "3005", "3007-3008"]);
        assert_eq!(tcp.free_port_count, 6);

        let udp = &report.sections[1];
        let compact: Vec<String> = udp.ranges.iter().map(|item| item.compact()).collect();
        assert_eq!(compact, vec!["3000-3001", "3003-3008"]);
        assert_eq!(udp.free_port_count, 8);

        let tcp_only = build_free_report(&scan, range, ProtocolFilter::Tcp);
        assert_eq!(tcp_only.sections.len(), 1);
    }

    #[test]
    fn live_scan_without_docker_reads_windows_socket_tables() {
        let result = scan(&ScanOptions {
            use_docker: false,
            docker_context: None,
        })
        .expect("live Windows socket scan should succeed");
        assert_eq!(result.docker.status, crate::model::DockerStatus::Disabled);
        assert!(!result.system.hostname.is_empty());
        assert!(
            !result.entries.is_empty(),
            "expected at least one bound Windows socket"
        );
        assert!(
            result
                .entries
                .iter()
                .any(|entry| entry.source == EntrySource::Windows)
        );
        assert!(
            result
                .entries
                .iter()
                .any(|entry| entry.protocol == Protocol::Tcp)
        );
        assert!(
            result
                .entries
                .iter()
                .any(|entry| entry.protocol == Protocol::Udp)
        );
    }
}
