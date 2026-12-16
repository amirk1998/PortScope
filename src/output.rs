use std::env;
use std::io::IsTerminal;

use crate::cli::ProtocolFilter;
use crate::model::{
    DockerMapping, DockerSnapshot, DockerStatus, EntrySource, FreePortsReport, PortEntry, Protocol,
    ScanResult, SocketState,
};
use crate::scanner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    color: bool,
}

impl Style {
    pub const fn new(color: bool) -> Self {
        Self { color }
    }

    pub const fn plain() -> Self {
        Self { color: false }
    }

    fn wrap(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn title(self, text: &str) -> String {
        self.wrap("1;36", text)
    }

    fn heading(self, text: &str) -> String {
        self.wrap("1;36", text)
    }

    fn bold(self, text: &str) -> String {
        self.wrap("1", text)
    }

    fn dim(self, text: &str) -> String {
        self.wrap("2", text)
    }

    fn state_cell(self, text: &str) -> String {
        if !self.color {
            return text.to_string();
        }
        let code = match text {
            "LISTENING" | "BOUND" => "32",
            "PUBLISHED" => "1;35",
            _ => "33",
        };
        self.wrap(code, text)
    }

    fn docker_cell(self, text: &str) -> String {
        if !self.color {
            return text.to_string();
        }
        if let Some(rest) = text.strip_prefix("[DOCKER]") {
            format!("{}{rest}", self.wrap("1;32", "[DOCKER]"))
        } else {
            text.to_string()
        }
    }
}

pub fn color_enabled(no_color: bool) -> bool {
    if no_color {
        return false;
    }
    if env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if env::var("TERM").is_ok_and(|term| term.eq_ignore_ascii_case("dumb")) {
        return false;
    }
    if !std::io::stdout().is_terminal() {
        return false;
    }
    enable_virtual_terminal()
}

#[cfg(windows)]
fn enable_virtual_terminal() -> bool {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE,
        SetConsoleMode,
    };

    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut mode = 0u32;
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return false;
    }
    if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
        return true;
    }
    unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 }
}

#[cfg(not(windows))]
fn enable_virtual_terminal() -> bool {
    true
}

pub fn render_overview(scan: &ScanResult, style: Style) -> String {
    let entries = scanner::filter_occupied(scan, ProtocolFilter::Both, false);
    let mut out = String::new();

    out.push_str(&style.title(&format!(
        "PORTSCOPE {} - Windows port inspector",
        env!("CARGO_PKG_VERSION")
    )));
    out.push('\n');
    out.push_str(&style.dim(&"=".repeat(48)));
    out.push('\n');
    out.push_str(&section_heading("SYSTEM INFORMATION", style));
    out.push_str(&key_values(
        &[
            ("Host", scan.system.hostname.clone()),
            ("System", scan.system.operating_system.clone()),
            ("Snapshot", scan.system.generated_at_display.clone()),
            ("Docker", docker_status_text(&scan.docker)),
        ],
        "",
        style,
    ));
    out.push('\n');

    out.push_str(&section_heading("OCCUPIED PORTS", style));
    out.push_str(&style.dim("  TCP listeners, bound UDP sockets, and Docker-published ports"));
    out.push_str("\n\n");
    out.push_str(&render_occupied_entries(&entries, false, style));
    out.push('\n');

    let note = docker_only_note(&entries);
    if !note.is_empty() {
        out.push_str(&note);
        out.push('\n');
    }

    out.push_str(&section_heading("SUMMARY", style));
    out.push_str(&render_summary(scan, &entries, style));
    out
}

pub fn render_occupied(
    scan: &ScanResult,
    filter: ProtocolFilter,
    detailed: bool,
    style: Style,
) -> String {
    let entries = scanner::filter_occupied(scan, filter, detailed);
    let view = if detailed {
        "detailed (all TCP states with remote endpoints, plus bound UDP sockets)"
    } else {
        "compact (TCP listeners and bound UDP sockets)"
    };

    let mut out = String::new();
    out.push_str(&section_heading("OCCUPIED PORTS", style));
    out.push_str(&key_values(
        &[
            ("Scope", filter.label().to_string()),
            ("View", view.to_string()),
            ("Docker", docker_status_text(&scan.docker)),
        ],
        "",
        style,
    ));
    out.push('\n');

    if entries.is_empty() {
        out.push_str(&style.dim("  No matching occupied ports."));
        out.push('\n');
    } else {
        out.push_str(&render_occupied_entries(&entries, detailed, style));
    }
    out.push('\n');

    let note = docker_only_note(&entries);
    if !note.is_empty() {
        out.push_str(&note);
        out.push('\n');
    }
    out
}

pub fn render_free(scan: &ScanResult, report: &FreePortsReport, style: Style) -> String {
    let protocols = report
        .sections
        .iter()
        .map(|section| section.protocol.as_str())
        .collect::<Vec<_>>()
        .join(" + ");

    let mut out = String::new();
    out.push_str(&section_heading("AVAILABLE PORTS", style));
    out.push_str(&key_values(
        &[
            ("Requested range", report.requested_range.to_string()),
            ("Protocol", protocols),
            ("Basis", scan.docker.basis_description()),
        ],
        "",
        style,
    ));
    out.push('\n');

    let requested_count = report.requested_range.port_count();
    for section in &report.sections {
        let label = format!("{} - NOT CURRENTLY BOUND", section.protocol.as_str());
        out.push_str(&section_heading(&label, style));
        out.push_str(&key_values(
            &[
                (
                    "Free ports",
                    format!("{} of {}", section.free_port_count, requested_count),
                ),
                ("Ranges", section.ranges.len().to_string()),
            ],
            "  ",
            style,
        ));
        if section.ranges.is_empty() {
            out.push_str(&format!("{}\n", style.dim("  (none)")));
        } else {
            out.push('\n');
            for range in &section.ranges {
                out.push_str(&format!("  {}\n", range.compact()));
            }
        }
        out.push('\n');
    }

    out.push_str(
        "Note: \"free\" means not currently bound or published in this snapshot, not a guarantee\n\
         \x20     that a port can be bound. Windows excluded port ranges, permissions, and processes\n\
         \x20     binding the port between scan and use can still prevent binding.\n",
    );
    out
}

pub fn render_inspect(
    scan: &ScanResult,
    port: u16,
    filter: ProtocolFilter,
    style: Style,
) -> String {
    let entries = scanner::filter_port(scan, port, filter);
    let mut out = String::new();
    out.push_str(&section_heading(&format!("INSPECT PORT {port}"), style));
    out.push_str(&key_values(
        &[
            ("Protocol filter", filter.label().to_string()),
            ("Docker", docker_status_text(&scan.docker)),
        ],
        "",
        style,
    ));
    out.push('\n');

    if entries.is_empty() {
        out.push_str(&style.bold(&format!(
            "No local endpoints found for port {port} ({}) in this snapshot.",
            filter.label()
        )));
        out.push_str("\n\n");
        out.push_str(
            &style.dim("This reflects the current Windows socket table and Docker snapshot only."),
        );
        out.push('\n');
        return out;
    }

    for (index, entry) in entries.iter().enumerate() {
        out.push_str(&render_inspect_entry(index + 1, entry, style));
    }

    if entries.iter().any(|entry| entry.is_docker_only()) {
        out.push_str(&style.dim(
            "Note: PUBLISHED entries come from Docker and were not seen in the Windows socket table.",
        ));
        out.push('\n');
    }
    out
}

pub fn docker_status_text(docker: &DockerSnapshot) -> String {
    match docker.status {
        DockerStatus::Running => {
            let context = docker
                .context
                .as_deref()
                .filter(|value| !value.is_empty())
                .unwrap_or("unknown");
            let count = docker.mappings.len();
            let label = if count == 1 { "mapping" } else { "mappings" };
            format!("Running (context '{context}') - {count} published port {label}")
        }
        DockerStatus::Unavailable => "Unavailable - Windows socket inspection only".to_string(),
        DockerStatus::Disabled => {
            "Disabled (--no-docker) - Windows socket inspection only".to_string()
        }
    }
}

fn section_heading(title: &str, style: Style) -> String {
    format!(
        "{}\n{}\n",
        style.heading(title),
        style.dim(&"-".repeat(title.chars().count()))
    )
}

fn key_values(pairs: &[(&str, String)], indent: &str, style: Style) -> String {
    let width = pairs
        .iter()
        .map(|(key, _)| key.chars().count())
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (key, value) in pairs {
        out.push_str(indent);
        out.push_str(&style.dim(&format!("{key:<width$}")));
        out.push_str(" : ");
        out.push_str(value);
        out.push('\n');
    }
    out
}

fn column_widths(headers: &[&str], rows: &[Vec<String>]) -> Vec<usize> {
    let mut widths: Vec<usize> = headers
        .iter()
        .map(|header| header.chars().count())
        .collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate().take(widths.len()) {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }
    widths
}

fn join_cells(
    cells: &[String],
    widths: &[usize],
    right_aligned: &[bool],
    decorate: &dyn Fn(usize, &str) -> String,
) -> String {
    let mut line = String::new();
    for (index, raw) in cells.iter().enumerate() {
        if index > 0 {
            line.push_str("  ");
        }
        let width = widths.get(index).copied().unwrap_or(0);
        let padding = width.saturating_sub(raw.chars().count());
        let decorated = decorate(index, raw);
        if right_aligned.get(index).copied().unwrap_or(false) {
            line.push_str(&" ".repeat(padding));
            line.push_str(&decorated);
        } else {
            line.push_str(&decorated);
            line.push_str(&" ".repeat(padding));
        }
    }
    line.trim_end().to_string()
}

fn render_table(
    headers: &[&str],
    right_aligned: &[bool],
    rows: &[Vec<String>],
    style: Style,
    decorate: &dyn Fn(usize, &str) -> String,
) -> String {
    let widths = column_widths(headers, rows);
    let header_cells: Vec<String> = headers.iter().map(|header| (*header).to_string()).collect();
    let mut out = String::new();
    out.push_str(&join_cells(
        &header_cells,
        &widths,
        right_aligned,
        &|_, raw| style.bold(raw),
    ));
    out.push('\n');
    for row in rows {
        out.push_str(&join_cells(row, &widths, right_aligned, decorate));
        out.push('\n');
    }
    out
}

fn render_occupied_entries(entries: &[&PortEntry], detailed: bool, style: Style) -> String {
    if detailed {
        render_detailed_entries(entries, style)
    } else {
        let headers = [
            "PROTO",
            "LOCAL ADDRESS",
            "STATE",
            "PID",
            "PROCESS",
            "DOCKER",
        ];
        let right_aligned = [false, false, false, true, false, false];
        let rows: Vec<Vec<String>> = entries
            .iter()
            .map(|entry| {
                vec![
                    entry.protocol.as_str().to_string(),
                    entry.local_endpoint(),
                    entry.state.label().into_owned(),
                    pid_text(entry),
                    process_text(entry),
                    compact_docker_cell(entry),
                ]
            })
            .collect();
        let decorate = |column: usize, raw: &str| match column {
            2 => style.state_cell(raw),
            5 => style.docker_cell(raw),
            _ => raw.to_string(),
        };
        render_table(&headers, &right_aligned, &rows, style, &decorate)
    }
}

fn render_detailed_entries(entries: &[&PortEntry], style: Style) -> String {
    let headers = [
        "PROTO",
        "FAMILY",
        "LOCAL ADDRESS",
        "REMOTE ADDRESS",
        "STATE",
        "PID",
        "PROCESS",
        "DOCKER",
    ];
    let right_aligned = [false, false, false, false, false, true, false, false];
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|entry| {
            vec![
                entry.protocol.as_str().to_string(),
                entry.address_family.as_str().to_string(),
                entry.local_endpoint(),
                remote_text(entry),
                entry.state.label().into_owned(),
                pid_text(entry),
                process_text(entry),
                detailed_docker_cell(entry),
            ]
        })
        .collect();
    let widths = column_widths(&headers, &rows);
    let header_cells: Vec<String> = headers.iter().map(|header| (*header).to_string()).collect();
    let decorate = |column: usize, raw: &str| match column {
        4 => style.state_cell(raw),
        7 => style.docker_cell(raw),
        _ => raw.to_string(),
    };

    let mut out = String::new();
    out.push_str(&join_cells(
        &header_cells,
        &widths,
        &right_aligned,
        &|_, raw| style.bold(raw),
    ));
    out.push('\n');

    for (row, entry) in rows.iter().zip(entries.iter()) {
        out.push_str(&join_cells(row, &widths, &right_aligned, &decorate));
        out.push('\n');
        for mapping in &entry.docker_mappings {
            out.push_str(&format!(
                "    {} {}\n",
                style.dim("Docker:"),
                style.dim(&docker_mapping_line(mapping))
            ));
        }
        if let Some(path) = entry
            .executable_path
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            out.push_str(&format!(
                "    {} {}\n",
                style.dim("Path  :"),
                style.dim(path)
            ));
        }
    }
    out
}

fn render_inspect_entry(index: usize, entry: &PortEntry, style: Style) -> String {
    let mut out = String::new();
    let heading = format!(
        "[{index}] {} {}",
        entry.protocol.as_str(),
        entry.local_endpoint()
    );
    out.push_str(&format!(
        "{}  {}\n",
        style.bold(&heading),
        style.state_cell(&entry.state.label())
    ));

    let executable_path = entry
        .executable_path
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .map_or_else(|| "-".to_string(), str::to_string);
    let source = if entry.is_docker_only() {
        "Docker (not in Windows socket table)"
    } else {
        "Windows socket table"
    };
    let docker_summary = match entry.docker_mappings.len() {
        0 => "no".to_string(),
        1 => "yes (1 mapping)".to_string(),
        count => format!("yes ({count} mappings)"),
    };

    out.push_str(&key_values(
        &[
            ("Local endpoint", entry.local_endpoint()),
            ("Address family", entry.address_family.as_str().to_string()),
            ("State", entry.state.label().into_owned()),
            ("Remote endpoint", remote_text(entry)),
            ("PID", pid_text(entry)),
            ("Process", process_text(entry)),
            ("Executable path", executable_path),
            ("Source", source.to_string()),
            ("Docker", docker_summary),
        ],
        "  ",
        style,
    ));

    for (mapping_index, mapping) in entry.docker_mappings.iter().enumerate() {
        let marker = if entry.docker_mappings.len() == 1 {
            format!("[DOCKER] {}", non_empty_or_dash(&mapping.container_name))
        } else {
            format!(
                "[DOCKER] {} ({}/{})",
                non_empty_or_dash(&mapping.container_name),
                mapping_index + 1,
                entry.docker_mappings.len()
            )
        };
        out.push_str(&format!("  {}\n", style.docker_cell(&marker)));
        let container_id = non_empty_or_dash(&mapping.container_id);
        let image = non_empty_or_dash(&mapping.image);
        let context = mapping
            .context
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map_or_else(|| "-".to_string(), str::to_string);
        out.push_str(&key_values(
            &[
                ("Container ID", container_id),
                ("Image", image),
                (
                    "Port mapping",
                    format!(
                        "{} -> {}/{}",
                        mapping.host_endpoint(),
                        mapping.container_port,
                        mapping.protocol.lower()
                    ),
                ),
                ("Context", context),
            ],
            "    ",
            style,
        ));
        if mapping_index + 1 < entry.docker_mappings.len() {
            out.push('\n');
        }
    }
    out.push('\n');
    out
}

fn render_summary(scan: &ScanResult, visible_entries: &[&PortEntry], style: Style) -> String {
    let tcp_listeners = scan
        .entries
        .iter()
        .filter(|entry| {
            entry.source == EntrySource::Windows
                && entry.protocol == Protocol::Tcp
                && entry.state == SocketState::Listening
        })
        .count();
    let udp_bound = scan
        .entries
        .iter()
        .filter(|entry| {
            entry.source == EntrySource::Windows
                && entry.protocol == Protocol::Udp
                && entry.state == SocketState::Bound
        })
        .count();
    let tcp_other = scan
        .entries
        .iter()
        .filter(|entry| {
            entry.source == EntrySource::Windows
                && entry.protocol == Protocol::Tcp
                && entry.state != SocketState::Listening
        })
        .count();
    let docker_only = scan
        .entries
        .iter()
        .filter(|entry| entry.is_docker_only())
        .count();

    let mut rows: Vec<(&str, String)> = vec![
        ("Listed entries", visible_entries.len().to_string()),
        ("TCP listeners", tcp_listeners.to_string()),
        ("UDP bound sockets", udp_bound.to_string()),
    ];
    if tcp_other > 0 {
        rows.push((
            "TCP other states",
            format!("{tcp_other} (hidden; use 'portscope occupied --detailed')"),
        ));
    }
    if scan.docker.status == DockerStatus::Running || !scan.docker.mappings.is_empty() {
        rows.push((
            "Docker published mappings",
            scan.docker.mappings.len().to_string(),
        ));
    }
    if docker_only > 0 {
        rows.push((
            "Docker-only published",
            format!("{docker_only} (not in Windows socket table)"),
        ));
    }
    key_values(&rows, "  ", style)
}

fn compact_docker_cell(entry: &PortEntry) -> String {
    if entry.docker_mappings.is_empty() {
        return "-".to_string();
    }
    entry
        .docker_mappings
        .iter()
        .map(|mapping| {
            format!(
                "[DOCKER] {} -> {}/{}",
                non_empty_or_dash(&mapping.container_name),
                mapping.container_port,
                mapping.protocol.lower()
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn detailed_docker_cell(entry: &PortEntry) -> String {
    let Some(first) = entry.docker_mappings.first() else {
        return "-".to_string();
    };
    let extra = entry.docker_mappings.len() - 1;
    let name = non_empty_or_dash(&first.container_name);
    if extra == 0 {
        format!("[DOCKER] {name}")
    } else {
        format!("[DOCKER] {name} (+{extra})")
    }
}

fn docker_mapping_line(mapping: &DockerMapping) -> String {
    let context = mapping
        .context
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("-");
    let container_id = mapping.short_container_id();
    let container_id = if container_id.is_empty() {
        "-"
    } else {
        container_id
    };
    format!(
        "container {} | image {} | {} -> {}/{} | id {} | context {}",
        non_empty_or_dash(&mapping.container_name),
        non_empty_or_dash(&mapping.image),
        mapping.host_endpoint(),
        mapping.container_port,
        mapping.protocol.lower(),
        container_id,
        context,
    )
}

fn docker_only_note(entries: &[&PortEntry]) -> String {
    if entries.iter().any(|entry| entry.is_docker_only()) {
        "Note: PUBLISHED rows were reported by Docker but were not seen in the Windows socket table.\n\
         \x20     They are included here and treated as occupied for free-port checks.\n"
            .to_string()
    } else {
        String::new()
    }
}

fn pid_text(entry: &PortEntry) -> String {
    entry
        .pid
        .map_or_else(|| "-".to_string(), |pid| pid.to_string())
}

fn process_text(entry: &PortEntry) -> String {
    entry
        .process_name
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .map_or_else(|| "-".to_string(), str::to_string)
}

fn remote_text(entry: &PortEntry) -> String {
    entry.remote_endpoint().unwrap_or_else(|| "-".to_string())
}

fn non_empty_or_dash(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        "-".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AddressFamily, DockerMapping, DockerSnapshot, EntrySource, PortEntry, PortRange,
        ScanResult, SocketState, SystemInfo,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn test_system() -> SystemInfo {
        SystemInfo {
            hostname: "TEST-PC".to_string(),
            operating_system: "Windows 11 Test".to_string(),
            generated_at: "2026-12-16T12:00:00+00:00".to_string(),
            generated_at_display: "2026-12-16 12:00:00 +00:00".to_string(),
            file_stamp: "20261216-120000".to_string(),
        }
    }

    fn docker_mapping(
        host_ip: IpAddr,
        host_port: u16,
        container_port: u16,
        name: &str,
    ) -> DockerMapping {
        DockerMapping {
            context: Some("kiri".to_string()),
            container_name: name.to_string(),
            container_id: "3f9e254a3cf731525c3a313586c38ed6812d05dfb6082e8585ae7d63045e57fe"
                .to_string(),
            image: "postgres:18.7".to_string(),
            host_ip,
            host_port,
            container_port,
            protocol: Protocol::Tcp,
        }
    }

    fn listener(local_ip: IpAddr, port: u16, pid: u32, name: &str) -> PortEntry {
        PortEntry {
            protocol: Protocol::Tcp,
            address_family: AddressFamily::from_ip(local_ip),
            local_ip,
            local_scope_id: 0,
            local_port: port,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state: SocketState::Listening,
            pid: Some(pid),
            process_name: Some(name.to_string()),
            executable_path: Some(r"C:\Program Files\PostgreSQL\18\bin\postgres.exe".to_string()),
            docker_mappings: Vec::new(),
            source: EntrySource::Windows,
        }
    }

    fn sample_scan() -> ScanResult {
        let mut docker_socket = listener(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            5433,
            12480,
            "com.docker.backend.exe",
        );
        docker_socket.docker_mappings = vec![docker_mapping(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            5433,
            5432,
            "postgres18-dev",
        )];

        let established = PortEntry {
            protocol: Protocol::Tcp,
            address_family: AddressFamily::Ipv4,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_scope_id: 0,
            local_port: 50000,
            remote_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            remote_scope_id: 0,
            remote_port: Some(443),
            state: SocketState::Established,
            pid: Some(777),
            process_name: Some("browser.exe".to_string()),
            executable_path: Some(r"C:\Program Files\Browser\browser.exe".to_string()),
            docker_mappings: Vec::new(),
            source: EntrySource::Windows,
        };

        let published = PortEntry {
            protocol: Protocol::Tcp,
            address_family: AddressFamily::Ipv4,
            local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_scope_id: 0,
            local_port: 3333,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state: SocketState::Published,
            pid: None,
            process_name: None,
            executable_path: None,
            docker_mappings: vec![docker_mapping(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                3333,
                80,
                "drawdb-app",
            )],
            source: EntrySource::Docker,
        };

        let udp = PortEntry {
            protocol: Protocol::Udp,
            address_family: AddressFamily::Ipv6,
            local_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            local_scope_id: 0,
            local_port: 5353,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state: SocketState::Bound,
            pid: Some(900),
            process_name: Some("svchost.exe".to_string()),
            executable_path: None,
            docker_mappings: Vec::new(),
            source: EntrySource::Windows,
        };

        let mappings = vec![
            docker_mapping(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                5433,
                5432,
                "postgres18-dev",
            ),
            docker_mapping(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3333, 80, "drawdb-app"),
        ];
        ScanResult {
            system: test_system(),
            docker: DockerSnapshot::running(Some("kiri".to_string()), mappings),
            entries: vec![published, docker_socket, established, udp],
        }
    }

    #[test]
    fn overview_is_compact_and_lists_docker_published_ports() {
        let output = render_overview(&sample_scan(), Style::plain());
        assert!(output.starts_with("PORTSCOPE "));
        assert!(output.contains("SYSTEM INFORMATION"));
        assert!(output.contains("Host"));
        assert!(output.contains("TEST-PC"));
        assert!(output.contains("Docker"));
        assert!(output.contains("Running (context 'kiri') - 2 published port mappings"));
        assert!(output.contains("OCCUPIED PORTS"));
        assert!(output.contains("[DOCKER] postgres18-dev -> 5432/tcp"));
        assert!(output.contains("[DOCKER] drawdb-app -> 80/tcp"));
        assert!(!output.contains("ESTABLISHED"));
        assert!(!output.contains("203.0.113.5"));
        assert!(output.contains("SUMMARY"));
        assert!(output.contains("TCP other states"));
        assert!(output.contains("hidden; use 'portscope occupied --detailed'"));
        assert!(output.contains("Docker-only published"));
        assert!(output.contains("PUBLISHED rows were reported by Docker"));
        assert!(
            !output.contains('\x1b'),
            "plain style must not emit ANSI escapes"
        );
    }

    #[test]
    fn occupied_detailed_shows_all_states_remote_endpoints_and_mapping_details() {
        let scan = sample_scan();
        let output = render_occupied(&scan, ProtocolFilter::Both, true, Style::plain());
        assert!(output.contains("ESTABLISHED"));
        assert!(output.contains("203.0.113.5:443"));
        assert!(output.contains("IPv6"));
        assert!(output.contains("[::1]:5353"));
        assert!(output.contains("BOUND"));
        assert!(output.contains(
            "Docker: container postgres18-dev | image postgres:18.7 | 127.0.0.1:5433 -> 5432/tcp | id 3f9e254a3cf7 | context kiri"
        ));
        assert!(output.contains(r"Path  : C:\Program Files\PostgreSQL\18\bin\postgres.exe"));
    }

    #[test]
    fn occupied_compact_keeps_docker_only_entries_and_filters_protocols() {
        let scan = sample_scan();
        let output = render_occupied(&scan, ProtocolFilter::Tcp, false, Style::plain());
        assert!(output.contains("[DOCKER] drawdb-app -> 80/tcp"));
        assert!(output.contains("PUBLISHED"));
        assert!(output.contains("127.0.0.1:5433"));
        assert!(!output.contains("ESTABLISHED"));
        assert!(!output.contains("5353"));

        let udp_output = render_occupied(&scan, ProtocolFilter::Udp, false, Style::plain());
        assert!(udp_output.contains("5353"));
        assert!(!udp_output.contains("5433"));
        assert!(!udp_output.contains("[DOCKER]"));
    }

    #[test]
    fn colored_output_uses_ansi_sequences_for_headings_and_tags() {
        let output = render_occupied(
            &sample_scan(),
            ProtocolFilter::Both,
            false,
            Style::new(true),
        );
        assert!(output.contains("\x1b[1;36mOCCUPIED PORTS\x1b[0m"));
        assert!(output.contains("\x1b[1;32m[DOCKER]\x1b[0m"));
        assert!(output.contains("\x1b[32mLISTENING\x1b[0m"));
        assert!(output.contains("\x1b[1;35mPUBLISHED\x1b[0m"));
    }

    #[test]
    fn free_output_shows_sections_and_bindability_disclaimer() {
        let scan = sample_scan();
        let report = scanner::build_free_report(
            &scan,
            PortRange {
                start: 3330,
                end: 3340,
            },
            ProtocolFilter::Both,
        );
        let output = render_free(&scan, &report, Style::plain());
        assert!(output.contains("AVAILABLE PORTS"));
        assert!(output.contains("3330-3340"));
        assert!(output.contains("Windows socket table + Docker published ports (context kiri)"));
        assert!(output.contains("TCP - NOT CURRENTLY BOUND"));
        assert!(output.contains("UDP - NOT CURRENTLY BOUND"));
        assert!(output.contains("3330-3332"));
        assert!(output.contains("3334-3340"));
        assert!(output.contains("not a guarantee"));
        assert!(output.contains("Windows excluded port ranges, permissions"));
        assert!(
            !output.lines().any(|line| line.trim() == "3333"),
            "Docker-published 3333 must be excluded from free ports"
        );

        let tcp = scanner::build_free_report(
            &scan,
            PortRange {
                start: 3333,
                end: 3333,
            },
            ProtocolFilter::Tcp,
        );
        let tcp_output = render_free(&scan, &tcp, Style::plain());
        assert!(tcp_output.contains("0 of 1"));
        assert!(tcp_output.contains("(none)"));
    }

    #[test]
    fn inspect_output_shows_full_docker_details_and_executable_path() {
        let scan = sample_scan();
        let output = render_inspect(&scan, 5433, ProtocolFilter::Both, Style::plain());
        assert!(output.contains("INSPECT PORT 5433"));
        assert!(output.contains("[1] TCP 127.0.0.1:5433  LISTENING"));
        assert!(output.contains("Executable path"));
        assert!(output.contains(r"C:\Program Files\PostgreSQL\18\bin\postgres.exe"));
        assert!(output.contains("[DOCKER] postgres18-dev"));
        assert!(output.contains(
            "Container ID : 3f9e254a3cf731525c3a313586c38ed6812d05dfb6082e8585ae7d63045e57fe"
        ));
        assert!(output.contains("Image        : postgres:18.7"));
        assert!(output.contains("Port mapping : 127.0.0.1:5433 -> 5432/tcp"));
        assert!(output.contains("Context      : kiri"));
    }

    #[test]
    fn inspect_output_handles_missing_ports_and_docker_only_entries() {
        let scan = sample_scan();
        let missing = render_inspect(&scan, 65000, ProtocolFilter::Both, Style::plain());
        assert!(missing.contains("No local endpoints found for port 65000 (TCP + UDP)"));
        assert!(missing.contains("current Windows socket table and Docker snapshot only"));

        let published = render_inspect(&scan, 3333, ProtocolFilter::Tcp, Style::plain());
        assert!(published.contains("PUBLISHED"));
        assert!(published.contains("Docker (not in Windows socket table)"));
        assert!(published.lines().any(|line| {
            line.trim_start().starts_with("PID") && line.trim_end().ends_with(": -")
        }));
        assert!(published.contains("PUBLISHED entries come from Docker"));
    }

    #[test]
    fn docker_status_text_covers_unavailable_and_disabled() {
        let unavailable = DockerSnapshot::unavailable(None, "not running");
        assert_eq!(
            docker_status_text(&unavailable),
            "Unavailable - Windows socket inspection only"
        );
        assert_eq!(
            docker_status_text(&DockerSnapshot::disabled()),
            "Disabled (--no-docker) - Windows socket inspection only"
        );
    }
}
