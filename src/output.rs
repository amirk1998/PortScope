use std::env;
use std::io::IsTerminal;
use std::path::Path;

use crate::check::{CheckReport, DiagnosticStatus, POINT_IN_TIME_NOTE, PortDiagnostic};
use crate::cli::ProtocolFilter;
use crate::diff::{self, DiffResult, EndpointKey, EndpointRecord};
use crate::model::{
    AddressFamily, DockerMapping, DockerNetworkEndpoint, DockerSnapshot, DockerStatus, EntrySource,
    ExcludedPorts, FreePortsReport, NetworkInterface, PortEntry, Protocol, ScanResult, SocketState,
    describe_interface,
};
use crate::profiles::{Profile, ProfileSet};
use crate::scanner;
use crate::schema::{
    ContainerDocument, ContainerNetworkDocument, DockerMappingDocument, ExcludedRangeDocument,
    InterfaceDocument, PortDocument, PortScopeDocument,
};
use crate::snapshot::SnapshotListEntry;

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
    out.push_str(&render_occupied_entries(
        &entries,
        false,
        &scan.interfaces,
        style,
    ));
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
    render_occupied_view(scan, filter, detailed, &entries, None, style)
}

pub fn render_occupied_view(
    scan: &ScanResult,
    filter: ProtocolFilter,
    detailed: bool,
    entries: &[&PortEntry],
    filter_summary: Option<&str>,
    style: Style,
) -> String {
    let view = if detailed {
        "detailed (all TCP states with remote endpoints, plus bound UDP sockets)"
    } else {
        "compact (TCP listeners and bound UDP sockets)"
    };

    let mut out = String::new();
    out.push_str(&section_heading("OCCUPIED PORTS", style));
    let mut pairs = vec![
        ("Scope", filter.label().to_string()),
        ("View", view.to_string()),
        ("Docker", docker_status_text(&scan.docker)),
    ];
    if let Some(summary) = filter_summary {
        pairs.push(("Filters", summary.to_string()));
    }
    out.push_str(&key_values(&pairs, "", style));
    out.push('\n');

    if entries.is_empty() {
        out.push_str(&style.dim("  No matching occupied ports."));
        out.push('\n');
    } else {
        out.push_str(&render_occupied_entries(
            entries,
            detailed,
            &scan.interfaces,
            style,
        ));
    }
    out.push('\n');

    let note = docker_only_note(entries);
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
        out.push_str(&render_inspect_entry(
            index + 1,
            entry,
            &scan.interfaces,
            style,
        ));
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

fn render_occupied_entries(
    entries: &[&PortEntry],
    detailed: bool,
    interfaces: &[NetworkInterface],
    style: Style,
) -> String {
    if detailed {
        render_detailed_entries(entries, interfaces, style)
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

fn render_detailed_entries(
    entries: &[&PortEntry],
    interfaces: &[NetworkInterface],
    style: Style,
) -> String {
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
        out.push_str(&format!(
            "    {} {}\n",
            style.dim("Iface :"),
            style.dim(&describe_interface(interfaces, entry.local_ip))
        ));
    }
    out
}

fn render_inspect_entry(
    index: usize,
    entry: &PortEntry,
    interfaces: &[NetworkInterface],
    style: Style,
) -> String {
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
            ("Interface", describe_interface(interfaces, entry.local_ip)),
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
        let core_pairs = [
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
        ];
        out.push_str(&key_values(&core_pairs, "    ", style));
        let mut extra_pairs: Vec<(&str, String)> = Vec::new();
        if let Some(status) = mapping
            .container_status
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            extra_pairs.push(("Container status", status.to_string()));
        }
        if let Some(ip) = mapping.container_ip {
            extra_pairs.push(("Container IP", ip.to_string()));
        }
        if let Some(project) = mapping
            .compose_project
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            extra_pairs.push(("Compose project", project.to_string()));
        }
        if let Some(service) = mapping
            .compose_service
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            extra_pairs.push(("Compose service", service.to_string()));
        }
        if let Some(working_dir) = mapping
            .compose_working_dir
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            extra_pairs.push(("Compose workdir", working_dir.to_string()));
        }
        if !extra_pairs.is_empty() {
            out.push_str(&key_values(&extra_pairs, "    ", style));
        }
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

fn labeled_values(pairs: &[(String, String)], indent: &str, style: Style) -> String {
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

fn compact_range_text(start: u16, end: u16) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

fn format_host_endpoint(address: &str, port: u16) -> String {
    if address.contains(':') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

fn family_title(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "IPv4",
        AddressFamily::Ipv6 => "IPv6",
    }
}

fn diagnostic_status_cell(status: DiagnosticStatus, style: Style) -> String {
    let text = status.as_str();
    if !style.color {
        return text.to_string();
    }
    let code = match status {
        DiagnosticStatus::Occupied => "31",
        DiagnosticStatus::Excluded => "1;35",
        DiagnosticStatus::BindFailed => "33",
        DiagnosticStatus::Unknown => "33",
        DiagnosticStatus::BindableAtCheckTime => "32",
    };
    style.wrap(code, text)
}

// ---------------------------------------------------------------------------
// Reserved / excluded ranges
// ---------------------------------------------------------------------------

pub fn render_reserved(excluded: &ExcludedPorts, filter: ProtocolFilter, style: Style) -> String {
    let mut out = String::new();
    out.push_str(&section_heading("WINDOWS EXCLUDED PORT RANGES", style));
    out.push_str(&key_values(
        &[
            ("Scope", filter.label().to_string()),
            (
                "Source",
                "Windows (netsh interface ipv4/ipv6 show excludedportrange)".to_string(),
            ),
        ],
        "",
        style,
    ));
    out.push('\n');

    let mut summary: Vec<(String, String)> = Vec::new();
    let mut total_ranges = 0usize;
    let mut total_ports = 0u32;
    let mut total_errors = 0usize;

    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            if !filter.matches(protocol) {
                continue;
            }
            let title = format!(
                "{} {} EXCLUDED RANGES",
                family_title(family).to_ascii_uppercase(),
                protocol.as_str()
            );
            out.push_str(&format!("{}\n", style.bold(&title)));
            let ranges = excluded.ranges_for(family, protocol);
            let errors: Vec<_> = excluded
                .errors
                .iter()
                .filter(|error| error.family == family && error.protocol == protocol)
                .collect();
            let range_count = ranges.len();
            let port_count: u32 = ranges
                .iter()
                .map(|range| u32::from(range.end) - u32::from(range.start) + 1)
                .sum();
            total_ranges += range_count;
            total_ports += port_count;
            total_errors += errors.len();

            if !ranges.is_empty() {
                let rows: Vec<Vec<String>> = ranges
                    .iter()
                    .map(|range| {
                        vec![
                            compact_range_text(range.start, range.end),
                            (u32::from(range.end) - u32::from(range.start) + 1).to_string(),
                            if range.administered {
                                "yes".to_string()
                            } else {
                                "no".to_string()
                            },
                        ]
                    })
                    .collect();
                out.push_str(&render_table(
                    &["RANGE", "PORTS", "ADMINISTERED"],
                    &[false, true, false],
                    &rows,
                    style,
                    &|_, raw| raw.to_string(),
                ));
            } else if errors.is_empty() {
                out.push_str(&style.dim(&format!(
                    "  No excluded ranges were reported by Windows for {} {}.",
                    family_title(family),
                    protocol.as_str()
                )));
                out.push('\n');
            } else {
                out.push_str(&style.dim(&format!(
                    "  No excluded ranges were parsed for {} {}, and the Windows query failed.",
                    family_title(family),
                    protocol.as_str()
                )));
                out.push('\n');
            }
            for error in &errors {
                out.push_str(&format!(
                    "  {} {}\n",
                    style.wrap("1;33", "QUERY ERROR:"),
                    error.message
                ));
            }
            out.push('\n');

            summary.push((
                format!("{} {} ranges", family_title(family), protocol.as_str()),
                format!("{range_count} range(s), {port_count} port(s)"),
            ));
        }
    }

    out.push_str(&section_heading("SUMMARY", style));
    summary.push((
        "Total excluded ranges".to_string(),
        format!("{total_ranges} range(s), {total_ports} port(s)"),
    ));
    summary.push(("Query errors".to_string(), total_errors.to_string()));
    summary.push((
        "Socket occupancy".to_string(),
        "not part of this list; use 'portscope occupied'".to_string(),
    ));
    summary.push((
        "Bind probe results".to_string(),
        "not part of this list; use 'portscope check PORT'".to_string(),
    ));
    out.push_str(&labeled_values(&summary, "  ", style));
    out.push('\n');
    out.push_str(&style.dim(
        "Notes:\n\
         \x20 - Windows dynamic/ephemeral client port ranges (show dynamicportrange) are a separate\n\
         \x20   concept and are not listed or classified as excluded ranges.\n\
         \x20 - A port inside an excluded range is not guaranteed to be unavailable under every\n\
         \x20   socket configuration. 'portscope check' reports OS exclusion facts and the actual\n\
         \x20   bind-probe result separately.\n",
    ));
    out
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

fn interface_rows(interfaces: &[InterfaceDocument]) -> Vec<Vec<String>> {
    interfaces
        .iter()
        .map(|interface| {
            vec![
                non_empty_or_dash(&interface.name),
                non_empty_or_dash(&interface.alias),
                interface.index.to_string(),
                interface.status.clone(),
                join_or_dash(&interface.ipv4_addresses),
                join_or_dash(&interface.ipv6_addresses),
            ]
        })
        .collect()
}

fn join_or_dash<T: std::fmt::Display>(items: &[T]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items
            .iter()
            .map(|item| item.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn render_interfaces(interfaces: &[NetworkInterface], style: Style) -> String {
    let mut out = String::new();
    out.push_str(&section_heading("NETWORK INTERFACES", style));
    out.push_str(&key_values(
        &[
            (
                "Source",
                "Windows IP Helper API (GetAdaptersAddresses)".to_string(),
            ),
            ("Count", interfaces.len().to_string()),
        ],
        "",
        style,
    ));
    out.push('\n');
    if interfaces.is_empty() {
        out.push_str(&style.dim("  No network interfaces were reported."));
        out.push('\n');
    } else {
        let rows: Vec<Vec<String>> = interfaces
            .iter()
            .map(|interface| {
                vec![
                    non_empty_or_dash(&interface.name),
                    non_empty_or_dash(&interface.alias),
                    interface.index.to_string(),
                    interface.status.clone(),
                    join_or_dash(&interface.ipv4_addresses),
                    join_or_dash(&interface.ipv6_addresses),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["NAME", "ALIAS", "INDEX", "STATUS", "IPV4", "IPV6"],
            &[false, false, true, false, false, false],
            &rows,
            style,
            &|column, raw| match column {
                3 if raw == "up" => style.wrap("32", raw),
                3 => style.wrap("33", raw),
                _ => raw.to_string(),
            },
        ));
    }
    out.push('\n');
    let up_count = interfaces
        .iter()
        .filter(|interface| interface.is_up())
        .count();
    let summary = vec![
        ("Interfaces".to_string(), interfaces.len().to_string()),
        (
            "Operational".to_string(),
            format!("up: {up_count}, not up: {}", interfaces.len() - up_count),
        ),
        (
            "Wildcard bindings".to_string(),
            "0.0.0.0 / :: apply to every interface and are never assigned to a single adapter"
                .to_string(),
        ),
    ];
    out.push_str(&section_heading("SUMMARY", style));
    out.push_str(&labeled_values(&summary, "  ", style));
    out
}

// ---------------------------------------------------------------------------
// Docker inspection
// ---------------------------------------------------------------------------

fn docker_endpoint_networks(networks: &[DockerNetworkEndpoint]) -> String {
    if networks.is_empty() {
        return "-".to_string();
    }
    networks
        .iter()
        .map(|network| match network.ip_address {
            Some(ip) => format!("{} ({})", network.network, ip),
            None => network.network.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn container_doc_networks(networks: &[ContainerNetworkDocument]) -> String {
    if networks.is_empty() {
        return "-".to_string();
    }
    networks
        .iter()
        .map(|network| match network.ip_address.as_deref() {
            Some(ip) if !ip.is_empty() => format!("{} ({})", network.network, ip),
            _ => network.network.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn compose_doc_text(
    project: Option<&str>,
    service: Option<&str>,
    working_dir: Option<&str>,
) -> String {
    let mut text = match (project, service) {
        (None, None) => "not a Compose container (no Compose labels)".to_string(),
        (Some(project), Some(service)) => format!("{project} / {service}"),
        (Some(project), None) => format!("{project} / (service not set)"),
        (None, Some(service)) => format!("(project not set) / {service}"),
    };
    if let Some(dir) = working_dir.filter(|value| !value.trim().is_empty()) {
        text.push_str(&format!(" | working dir {dir}"));
    }
    text
}

fn docker_metadata_or_absent(
    snapshot: &DockerSnapshot,
    value: Option<&str>,
    absent: &str,
) -> String {
    match value.filter(|item| !item.trim().is_empty()) {
        Some(item) => item.to_string(),
        None if !snapshot.inspect_succeeded => {
            "unavailable (container metadata inspection failed)".to_string()
        }
        None => absent.to_string(),
    }
}

pub fn render_docker(snapshot: &DockerSnapshot, style: Style) -> String {
    let mut out = String::new();
    out.push_str(&section_heading("DOCKER INSPECTION", style));
    let context_text = snapshot
        .context
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .map_or_else(
            || "default context used by the Docker CLI (not switched)".to_string(),
            |value| {
                format!("{value} (inspection-only; the global Docker context is never changed)")
            },
        );
    let metadata_text = match snapshot.status {
        DockerStatus::Running => {
            if snapshot.inspect_succeeded {
                if snapshot.metadata_enriched {
                    "succeeded (container status, Compose labels, and networks enriched)"
                        .to_string()
                } else {
                    "succeeded".to_string()
                }
            } else {
                "failed or not available - container IP/Compose metadata is unavailable, not known absent"
                    .to_string()
            }
        }
        DockerStatus::Unavailable => "not queried (daemon unavailable)".to_string(),
        DockerStatus::Disabled => "not queried (Docker inspection disabled)".to_string(),
    };
    out.push_str(&key_values(
        &[
            ("Status", snapshot.status.as_str().to_string()),
            ("Context", context_text),
            ("Metadata inspection", metadata_text),
        ],
        "",
        style,
    ));
    if let Some(warning) = snapshot
        .warning
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        if snapshot.status != DockerStatus::Running {
            out.push_str(&format!("{} {}\n", style.wrap("1;33", "Warning:"), warning));
        }
    }
    out.push('\n');

    match snapshot.status {
        DockerStatus::Running => {
            out.push_str(&section_heading("PUBLISHED PORT MAPPINGS", style));
            if snapshot.mappings.is_empty() {
                out.push_str(&style.dim(
                    "  No published port mappings were reported by Docker for this context.\n  \
                     Docker is reachable, so this is known-absent data rather than an unavailable result.",
                ));
                out.push('\n');
            } else {
                let rows: Vec<Vec<String>> = snapshot
                    .mappings
                    .iter()
                    .map(|mapping| {
                        vec![
                            mapping.host_ip.to_string(),
                            mapping.protocol.as_str().to_string(),
                            mapping.host_port.to_string(),
                            non_empty_or_dash(&mapping.container_name),
                            mapping.container_port.to_string(),
                            mapping
                                .compose_service
                                .clone()
                                .unwrap_or_else(|| "-".to_string()),
                            non_empty_or_dash(&mapping.image),
                            mapping
                                .context
                                .clone()
                                .unwrap_or_else(|| "default".to_string()),
                        ]
                    })
                    .collect();
                out.push_str(&render_table(
                    &[
                        "HOST IP",
                        "PROTO",
                        "HOST PORT",
                        "CONTAINER",
                        "CONTAINER PORT",
                        "SERVICE",
                        "IMAGE",
                        "CONTEXT",
                    ],
                    &[false, false, true, false, true, false, false, false],
                    &rows,
                    style,
                    &|_, raw| raw.to_string(),
                ));
                out.push('\n');

                out.push_str(&section_heading("MAPPING DETAILS", style));
                for (index, mapping) in snapshot.mappings.iter().enumerate() {
                    out.push_str(&format!(
                        "{} {}\n",
                        style.bold(&format!("[{}]", index + 1)),
                        docker_mapping_heading(mapping)
                    ));
                    let details = vec![
                        (
                            "Container".to_string(),
                            format!(
                                "{} (id {})",
                                non_empty_or_dash(&mapping.container_name),
                                non_empty_or_dash(&mapping.container_id)
                            ),
                        ),
                        ("Image".to_string(), non_empty_or_dash(&mapping.image)),
                        (
                            "Container status".to_string(),
                            docker_metadata_or_absent(
                                snapshot,
                                mapping.container_status.as_deref(),
                                "not reported",
                            ),
                        ),
                        (
                            "Container IP".to_string(),
                            match mapping.container_ip {
                                Some(ip) => ip.to_string(),
                                None => docker_metadata_or_absent(
                                    snapshot,
                                    None,
                                    "no container IP reported",
                                ),
                            },
                        ),
                        (
                            "Compose".to_string(),
                            if snapshot.inspect_succeeded {
                                compose_doc_text(
                                    mapping.compose_project.as_deref(),
                                    mapping.compose_service.as_deref(),
                                    mapping.compose_working_dir.as_deref(),
                                )
                            } else {
                                docker_metadata_or_absent(snapshot, None, "not reported")
                            },
                        ),
                        (
                            "Context".to_string(),
                            mapping.context.clone().unwrap_or_else(|| {
                                "default (not explicitly specified)".to_string()
                            }),
                        ),
                    ];
                    out.push_str(&labeled_values(&details, "    ", style));
                    out.push('\n');
                }
            }

            out.push_str(&section_heading("CONTAINERS", style));
            if snapshot.containers.is_empty() {
                out.push_str(&style.dim(
                    "  No containers were reported by Docker for this context.\n  \
                     Docker is reachable, so this is known-absent data rather than an unavailable result.",
                ));
                out.push('\n');
            } else {
                let rows: Vec<Vec<String>> = snapshot
                    .containers
                    .iter()
                    .map(|container| {
                        let compose = if !snapshot.inspect_succeeded {
                            "unavailable (metadata inspection failed)".to_string()
                        } else if container.compose_project.is_none()
                            && container.compose_service.is_none()
                        {
                            "not a Compose container".to_string()
                        } else {
                            compose_doc_text(
                                container.compose_project.as_deref(),
                                container.compose_service.as_deref(),
                                container.compose_working_dir.as_deref(),
                            )
                        };
                        vec![
                            non_empty_or_dash(&container.name),
                            non_empty_or_dash(&container.id),
                            non_empty_or_dash(&container.image),
                            container
                                .status
                                .clone()
                                .unwrap_or_else(|| "not reported".to_string()),
                            compose,
                            docker_endpoint_networks(&container.networks),
                        ]
                    })
                    .collect();
                out.push_str(&render_table(
                    &[
                        "NAME",
                        "CONTAINER ID",
                        "IMAGE",
                        "STATUS",
                        "COMPOSE",
                        "NETWORKS",
                    ],
                    &[false, false, false, false, false, false],
                    &rows,
                    style,
                    &|_, raw| raw.to_string(),
                ));
                out.push('\n');
            }
        }
        DockerStatus::Unavailable => {
            out.push_str(&style.dim(
                "  Docker Engine metadata could not be retrieved for this context.\n  \
                 Unavailable Docker data is not the same as having no containers or mappings.\n  \
                 Windows host socket inspection continues to work normally.",
            ));
            out.push_str("\n\n");
        }
        DockerStatus::Disabled => {
            out.push_str(&style.dim(
                "  Docker inspection was disabled for this command; no Docker CLI calls were made.",
            ));
            out.push_str("\n\n");
        }
    }

    if snapshot.status == DockerStatus::Running {
        let containers_with_mappings = snapshot
            .containers
            .iter()
            .filter(|container| {
                snapshot
                    .mappings
                    .iter()
                    .any(|mapping| mapping.container_id == container.id)
            })
            .count();
        let compose_mappings = snapshot
            .mappings
            .iter()
            .filter(|mapping| {
                mapping.compose_project.is_some() || mapping.compose_service.is_some()
            })
            .count();
        let summary = vec![
            (
                "Containers".to_string(),
                snapshot.containers.len().to_string(),
            ),
            (
                "Containers with published mappings".to_string(),
                containers_with_mappings.to_string(),
            ),
            (
                "Published mappings".to_string(),
                snapshot.mappings.len().to_string(),
            ),
            (
                "Compose-associated mappings".to_string(),
                compose_mappings.to_string(),
            ),
            (
                "Metadata inspection".to_string(),
                if snapshot.inspect_succeeded {
                    "succeeded".to_string()
                } else {
                    "failed - metadata unavailable, not absent".to_string()
                },
            ),
        ];
        out.push_str(&section_heading("SUMMARY", style));
        out.push_str(&labeled_values(&summary, "  ", style));
        out.push('\n');
    }

    out.push_str(&style.dim(
        "Note: Docker Engine mappings are reported separately from Windows socket ownership.\n\
         \x20     Host process owners, when known, come from the Windows socket table and are never\n\
         \x20     invented for Docker-published mappings (see 'portscope occupied' or 'inspect').\n",
    ));
    out
}

fn docker_mapping_heading(mapping: &DockerMapping) -> String {
    let host = format_host_endpoint(&mapping.host_ip.to_string(), mapping.host_port);
    format!(
        "{}/{} -> {}:{}/{}",
        host,
        mapping.protocol.lower(),
        non_empty_or_dash(&mapping.container_name),
        mapping.container_port,
        mapping.protocol.lower()
    )
}

// ---------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------

pub fn render_search(
    query: &str,
    protocol: ProtocolFilter,
    entries: &[&PortEntry],
    detailed: bool,
    scan: &ScanResult,
    style: Style,
) -> String {
    let mut out = String::new();
    out.push_str(&section_heading("SEARCH RESULTS", style));
    out.push_str(&key_values(
        &[
            (
                "Query",
                format!("'{query}' (case-insensitive, all terms must match)"),
            ),
            ("Protocol scope", protocol.label().to_string()),
            ("Matches", entries.len().to_string()),
            (
                "View",
                if detailed {
                    "detailed (all TCP states, remote endpoints, binding details)".to_string()
                } else {
                    "compact (TCP listeners and bound UDP sockets)".to_string()
                },
            ),
        ],
        "",
        style,
    ));
    out.push('\n');
    if entries.is_empty() {
        out.push_str(&style.dim(&format!("  No occupied ports matched '{query}'.")));
        out.push('\n');
    } else {
        out.push_str(&render_occupied_entries(
            entries,
            detailed,
            &scan.interfaces,
            style,
        ));
    }
    out.push('\n');
    out.push_str(&style.dim(
        "Search covers occupied endpoints in this snapshot: Windows TCP listeners, bound UDP\n\
         sockets (and all TCP states with --detailed), and Docker-published mappings.\n\
         Use 'portscope free --range START-END' to inspect unbound ports.",
    ));
    out
}

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------

fn config_status_text(set: &ProfileSet) -> String {
    match (&set.config_path, set.config_exists) {
        (Some(path), true) => format!("{} (loaded)", path.display()),
        (Some(path), false) => format!("{} (not found; built-in profiles only)", path.display()),
        (None, _) => "APPDATA is not set (built-in profiles only)".to_string(),
    }
}

fn profile_source_text(profile: &Profile, set: &ProfileSet) -> String {
    if profile.builtin {
        "built-in".to_string()
    } else {
        match &set.config_path {
            Some(path) => format!("user config ({})", path.display()),
            None => "user config".to_string(),
        }
    }
}

fn profile_total_ports(profile: &Profile) -> u32 {
    profile
        .merged_ranges()
        .iter()
        .map(|range| u32::from(range.end) - u32::from(range.start) + 1)
        .sum()
}

pub fn render_profile_list(set: &ProfileSet, style: Style) -> String {
    let mut out = String::new();
    out.push_str(&section_heading("PORT PROFILES", style));
    out.push_str(&key_values(
        &[
            ("Config", config_status_text(set)),
            ("Profiles", set.profiles.len().to_string()),
        ],
        "",
        style,
    ));
    out.push('\n');
    let rows: Vec<Vec<String>> = set
        .profiles
        .values()
        .map(|profile| {
            vec![
                profile.name.clone(),
                if profile.builtin {
                    "built-in".to_string()
                } else {
                    "user".to_string()
                },
                profile.protocol.map_or_else(
                    || "TCP + UDP (default)".to_string(),
                    |value| value.label().to_string(),
                ),
                profile.ports_compact(),
                profile.description.clone(),
            ]
        })
        .collect();
    out.push_str(&render_table(
        &["NAME", "SOURCE", "PROTOCOL", "PORTS", "DESCRIPTION"],
        &[false, false, false, false, false],
        &rows,
        style,
        &|_, raw| raw.to_string(),
    ));
    out.push('\n');
    let builtin_count = set
        .profiles
        .values()
        .filter(|profile| profile.builtin)
        .count();
    let user_count = set.profiles.len() - builtin_count;
    let summary = vec![
        ("Built-in profiles".to_string(), builtin_count.to_string()),
        ("User profiles".to_string(), user_count.to_string()),
        ("Config location".to_string(), config_status_text(set)),
    ];
    out.push_str(&section_heading("SUMMARY", style));
    out.push_str(&labeled_values(&summary, "  ", style));
    out.push('\n');
    out.push_str(&style.dim(
        "Use 'portscope profile show NAME' for details or 'portscope profile NAME' to inspect it.\n\
         Profiles are named collections of ports and inspection preferences; they do not reserve\n\
         ports or change firewall or Windows exclusion settings.",
    ));
    out
}

pub fn render_profile_show(profile: &Profile, set: &ProfileSet, style: Style) -> String {
    let mut out = String::new();
    out.push_str(&section_heading(
        &format!("PROFILE {}", profile.name.to_ascii_uppercase()),
        style,
    ));
    let merged = profile
        .merged_ranges()
        .iter()
        .map(|range| range.compact())
        .collect::<Vec<_>>()
        .join(", ");
    let pairs = vec![
        ("Name".to_string(), profile.name.clone()),
        ("Description".to_string(), profile.description.clone()),
        ("Source".to_string(), profile_source_text(profile, set)),
        (
            "Protocol".to_string(),
            profile.protocol.map_or_else(
                || "TCP + UDP (default)".to_string(),
                |value| value.label().to_string(),
            ),
        ),
        (
            "Detailed view".to_string(),
            profile.detailed.map_or_else(
                || "compact (default)".to_string(),
                |value| value.to_string(),
            ),
        ),
        ("Ports".to_string(), profile.ports_compact()),
        ("Merged ranges".to_string(), merged),
        (
            "Port count".to_string(),
            profile_total_ports(profile).to_string(),
        ),
    ];
    out.push_str(&labeled_values(&pairs, "  ", style));
    out.push('\n');
    out.push_str(&style.dim(
        "A profile is an inspection shortcut: it selects ports and preferences and never reserves\n\
         ports. Run 'portscope profile NAME' to inspect the configured ports.",
    ));
    out
}

fn unmatched_profile_ranges(profile: &Profile, entries: &[&PortEntry]) -> (Vec<String>, u32) {
    let matched: std::collections::BTreeSet<u16> =
        entries.iter().map(|entry| entry.local_port).collect();
    let mut unmatched = Vec::new();
    let mut unmatched_count = 0u32;
    for range in profile.merged_ranges() {
        let mut start: Option<u16> = None;
        let mut last: Option<u16> = None;
        for port in range.start..=range.end {
            if matched.contains(&port) {
                if let (Some(first), Some(end)) = (start.take(), last.take()) {
                    unmatched.push(compact_range_text(first, end));
                }
            } else {
                unmatched_count += 1;
                if start.is_none() {
                    start = Some(port);
                }
                last = Some(port);
            }
        }
        if let (Some(first), Some(end)) = (start, last) {
            unmatched.push(compact_range_text(first, end));
        }
    }
    (unmatched, unmatched_count)
}

pub fn render_profile_run(
    profile: &Profile,
    set: &ProfileSet,
    scan: &ScanResult,
    entries: &[&PortEntry],
    effective_protocol: ProtocolFilter,
    detailed: bool,
    style: Style,
) -> String {
    let mut out = String::new();
    out.push_str(&section_heading(
        &format!("PROFILE {}", profile.name.to_ascii_uppercase()),
        style,
    ));
    let pairs = vec![
        ("Description".to_string(), profile.description.clone()),
        ("Source".to_string(), profile_source_text(profile, set)),
        ("Configured ports".to_string(), profile.ports_compact()),
        (
            "Effective protocol".to_string(),
            effective_protocol.label().to_string(),
        ),
        (
            "Effective view".to_string(),
            if detailed { "detailed" } else { "compact" }.to_string(),
        ),
        ("Docker".to_string(), docker_status_text(&scan.docker)),
    ];
    out.push_str(&labeled_values(&pairs, "  ", style));
    out.push('\n');

    out.push_str(&section_heading("MATCHING OCCUPIED ENDPOINTS", style));
    if entries.is_empty() {
        out.push_str(
            &style.dim("  No occupied endpoints match this profile's ports and protocol."),
        );
        out.push('\n');
    } else {
        out.push_str(&render_occupied_entries(
            entries,
            detailed,
            &scan.interfaces,
            style,
        ));
    }
    out.push('\n');

    let (unmatched, unmatched_count) = unmatched_profile_ranges(profile, entries);
    let unmatched_text = if unmatched.is_empty() {
        "none (every configured port matched at least one occupied endpoint)".to_string()
    } else {
        unmatched.join(", ")
    };
    let summary = vec![
        (
            "Configured ports".to_string(),
            profile_total_ports(profile).to_string(),
        ),
        (
            "Matching occupied endpoints".to_string(),
            entries.len().to_string(),
        ),
        (
            "Configured ports without a matching occupied endpoint".to_string(),
            format!("{unmatched_count} ({unmatched_text})"),
        ),
    ];
    out.push_str(&section_heading("SUMMARY", style));
    out.push_str(&labeled_values(&summary, "  ", style));
    out.push('\n');
    out.push_str(&style.dim(
        "Note: profiles are named inspection shortcuts and do not reserve ports. 'Without a matching\n\
         occupied endpoint' reflects only this snapshot; it is not a guarantee that a port can be bound.\n\
         Use 'portscope check PORT --address ADDR' before relying on a specific port.\n",
    ));
    out
}

// ---------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------

pub fn render_snapshot_list(
    entries: &[SnapshotListEntry],
    directory: &Path,
    style: Style,
) -> String {
    let mut out = String::new();
    out.push_str(&section_heading("SNAPSHOTS", style));
    out.push_str(&key_values(
        &[
            ("Directory", directory.display().to_string()),
            ("Snapshots", entries.len().to_string()),
        ],
        "",
        style,
    ));
    out.push('\n');
    if entries.is_empty() {
        out.push_str(&style.dim(&format!(
            "  No snapshots found in {}. Save one with 'portscope snapshot save NAME'.",
            directory.display()
        )));
        out.push('\n');
    } else {
        let rows: Vec<Vec<String>> = entries
            .iter()
            .map(|entry| match &entry.summary {
                Some(summary) => vec![
                    entry.name.clone(),
                    "OK".to_string(),
                    summary.generated_at.clone(),
                    summary.hostname.clone(),
                    summary.port_count.to_string(),
                    format!(
                        "{} ({} mappings)",
                        summary.docker_status, summary.docker_mapping_count
                    ),
                    entry.size_bytes.to_string(),
                    entry.path.display().to_string(),
                ],
                None => vec![
                    entry.name.clone(),
                    "INVALID".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                    entry.size_bytes.to_string(),
                    entry.path.display().to_string(),
                ],
            })
            .collect();
        out.push_str(&render_table(
            &[
                "NAME",
                "STATUS",
                "CAPTURED (UTC)",
                "HOST",
                "PORTS",
                "DOCKER",
                "BYTES",
                "PATH",
            ],
            &[false, false, false, false, true, false, true, false],
            &rows,
            style,
            &|column, raw| match column {
                1 if raw == "OK" => style.wrap("32", raw),
                1 => style.wrap("31", raw),
                _ => raw.to_string(),
            },
        ));
    }
    let invalid: Vec<&SnapshotListEntry> = entries.iter().filter(|entry| !entry.valid).collect();
    if !invalid.is_empty() {
        out.push('\n');
        out.push_str(&section_heading("PROBLEMS", style));
        for entry in &invalid {
            out.push_str(&format!(
                "  {} {}: {}\n",
                style.wrap("1;31", "INVALID"),
                entry.path.display(),
                entry.error.as_deref().unwrap_or("failed to parse snapshot")
            ));
        }
    }
    out.push('\n');
    let valid_count = entries.len() - invalid.len();
    let summary = vec![
        ("Valid snapshots".to_string(), valid_count.to_string()),
        ("Invalid files".to_string(), invalid.len().to_string()),
        (
            "Note".to_string(),
            "snapshots are point-in-time captures and are never overwritten silently".to_string(),
        ),
    ];
    out.push_str(&section_heading("SUMMARY", style));
    out.push_str(&labeled_values(&summary, "  ", style));
    out
}

fn port_doc_local_endpoint(port: &PortDocument) -> String {
    format_host_endpoint(&port.local_address, port.local_port)
}

fn port_doc_remote_endpoint(port: &PortDocument) -> String {
    match (&port.remote_address, port.remote_port) {
        (Some(address), Some(remote_port)) => format_host_endpoint(address, remote_port),
        (Some(address), None) => address.clone(),
        _ => "-".to_string(),
    }
}

fn process_doc_text(process: &crate::schema::ProcessDocument) -> String {
    match process
        .name
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        Some(name) => format!("{name} ({})", process.pid),
        None => format!("pid {}", process.pid),
    }
}

fn mapping_docs_compact(mappings: &[DockerMappingDocument]) -> String {
    if mappings.is_empty() {
        return "-".to_string();
    }
    mappings
        .iter()
        .map(|mapping| {
            format!(
                "{} -> {}/{}",
                non_empty_or_dash(&mapping.container_name),
                mapping.container_port,
                mapping.protocol
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn port_interface_text(port: &PortDocument) -> String {
    match port.interface_scope.as_str() {
        "wildcard" => "wildcard (all interfaces)".to_string(),
        "loopback" => "loopback".to_string(),
        _ => match port
            .interface
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            Some(name) => name.to_string(),
            None => port.interface_scope.clone(),
        },
    }
}

pub fn render_snapshot_show(
    document: &PortScopeDocument,
    path: Option<&Path>,
    style: Style,
) -> String {
    let mut out = String::new();
    let title = match &document.snapshot_name {
        Some(name) => format!("SNAPSHOT {name}"),
        None => "SNAPSHOT".to_string(),
    };
    out.push_str(&section_heading(&title, style));
    let mut meta: Vec<(String, String)> = Vec::new();
    if let Some(path) = path {
        meta.push(("File".to_string(), path.display().to_string()));
    }
    meta.extend([
        (
            "Schema version".to_string(),
            document.schema_version.clone(),
        ),
        ("Document type".to_string(), document.document_type.clone()),
        ("Captured (UTC)".to_string(), document.generated_at.clone()),
        ("Hostname".to_string(), document.system.hostname.clone()),
        (
            "Operating system".to_string(),
            document.system.operating_system.clone(),
        ),
        ("Scope".to_string(), document.filters.scope.clone()),
        ("Protocol".to_string(), document.filters.protocol.clone()),
        ("Detail".to_string(), document.filters.detail.clone()),
        (
            "All TCP states".to_string(),
            document.filters.all_states.to_string(),
        ),
    ]);
    if let Some(range) = &document.filters.requested_range {
        meta.push((
            "Requested range".to_string(),
            compact_range_text(range.start, range.end),
        ));
    }
    meta.push((
        "Occupied ports".to_string(),
        document.ports.len().to_string(),
    ));
    meta.push((
        "Docker".to_string(),
        match document.docker.context.as_deref() {
            Some(context) => format!("{} (context {context})", document.docker.status),
            None => document.docker.status.clone(),
        },
    ));
    if let Some(warning) = &document.docker.warning {
        meta.push(("Docker warning".to_string(), warning.clone()));
    }
    meta.push((
        "Excluded ranges".to_string(),
        document.excluded_port_ranges.len().to_string(),
    ));
    meta.push((
        "Network interfaces".to_string(),
        document.network_interfaces.len().to_string(),
    ));
    out.push_str(&labeled_values(&meta, "  ", style));
    out.push('\n');

    out.push_str(&section_heading("OCCUPIED PORTS", style));
    if document.ports.is_empty() {
        out.push_str(&style.dim("  This snapshot contains no occupied ports."));
        out.push('\n');
    } else {
        let rows: Vec<Vec<String>> = document
            .ports
            .iter()
            .map(|port| {
                vec![
                    port.protocol.to_ascii_uppercase(),
                    port.address_family.to_ascii_uppercase(),
                    port_doc_local_endpoint(port),
                    port_doc_remote_endpoint(port),
                    port.state.clone(),
                    port.process
                        .as_ref()
                        .map_or_else(|| "-".to_string(), |process| process.pid.to_string()),
                    port.process
                        .as_ref()
                        .map_or_else(|| "-".to_string(), process_doc_text),
                    port.source.clone(),
                    port_interface_text(port),
                    mapping_docs_compact(&port.docker_mappings),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &[
                "PROTO",
                "FAMILY",
                "LOCAL ADDRESS",
                "REMOTE ADDRESS",
                "STATE",
                "PID",
                "PROCESS",
                "SOURCE",
                "INTERFACE",
                "DOCKER",
            ],
            &[
                false, false, false, false, false, true, false, false, false, false,
            ],
            &rows,
            style,
            &|_, raw| raw.to_string(),
        ));
        out.push('\n');
    }

    out.push_str(&section_heading("DOCKER", style));
    let docker_meta = vec![
        ("Status".to_string(), document.docker.status.clone()),
        (
            "Context".to_string(),
            document
                .docker
                .context
                .clone()
                .unwrap_or_else(|| "default (not explicitly specified)".to_string()),
        ),
        (
            "Metadata enriched".to_string(),
            document.docker.metadata_enriched.to_string(),
        ),
        (
            "Inspect succeeded".to_string(),
            document.docker.inspect_succeeded.to_string(),
        ),
        (
            "Containers".to_string(),
            document.docker.containers.len().to_string(),
        ),
        (
            "Published mappings".to_string(),
            document.docker.mappings.len().to_string(),
        ),
    ];
    out.push_str(&labeled_values(&docker_meta, "  ", style));
    if !document.docker.mappings.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = document
            .docker
            .mappings
            .iter()
            .map(|mapping| {
                vec![
                    format_host_endpoint(&mapping.host_ip, mapping.host_port),
                    mapping.protocol.to_ascii_uppercase(),
                    non_empty_or_dash(&mapping.container_name),
                    mapping.container_port.to_string(),
                    mapping
                        .compose_service
                        .clone()
                        .unwrap_or_else(|| "-".to_string()),
                    non_empty_or_dash(&mapping.image),
                    mapping
                        .container_status
                        .clone()
                        .unwrap_or_else(|| "-".to_string()),
                    mapping
                        .container_ip
                        .clone()
                        .unwrap_or_else(|| "-".to_string()),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &[
                "HOST",
                "PROTO",
                "CONTAINER",
                "CONTAINER PORT",
                "SERVICE",
                "IMAGE",
                "STATUS",
                "CONTAINER IP",
            ],
            &[false, false, false, true, false, false, false, false],
            &rows,
            style,
            &|_, raw| raw.to_string(),
        ));
    }
    if !document.docker.containers.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = document
            .docker
            .containers
            .iter()
            .map(container_doc_row)
            .collect();
        out.push_str(&render_table(
            &[
                "NAME",
                "CONTAINER ID",
                "IMAGE",
                "STATUS",
                "COMPOSE",
                "NETWORKS",
            ],
            &[false, false, false, false, false, false],
            &rows,
            style,
            &|_, raw| raw.to_string(),
        ));
    }
    out.push('\n');

    out.push_str(&section_heading("EXCLUDED PORT RANGES", style));
    if document.excluded_port_ranges.is_empty() && document.excluded_query_errors.is_empty() {
        out.push_str(&style.dim("  No excluded ranges were recorded in this snapshot."));
        out.push('\n');
    } else {
        if !document.excluded_port_ranges.is_empty() {
            let rows: Vec<Vec<String>> = document
                .excluded_port_ranges
                .iter()
                .map(excluded_doc_row)
                .collect();
            out.push_str(&render_table(
                &["FAMILY", "PROTOCOL", "RANGE", "PORTS", "ADMINISTERED"],
                &[false, false, false, true, false],
                &rows,
                style,
                &|_, raw| raw.to_string(),
            ));
        }
        for error in &document.excluded_query_errors {
            out.push_str(&format!(
                "  {} {} {}: {}\n",
                style.wrap("1;33", "QUERY ERROR"),
                error.address_family.to_ascii_uppercase(),
                error.protocol.to_ascii_uppercase(),
                error.message
            ));
        }
    }
    out.push('\n');

    out.push_str(&section_heading("NETWORK INTERFACES", style));
    if document.network_interfaces.is_empty() {
        out.push_str(
            &style.dim("  No network interface information was recorded in this snapshot."),
        );
        out.push('\n');
    } else {
        let rows = interface_rows(&document.network_interfaces);
        out.push_str(&render_table(
            &["NAME", "ALIAS", "INDEX", "STATUS", "IPV4", "IPV6"],
            &[false, false, true, false, false, false],
            &rows,
            style,
            &|_, raw| raw.to_string(),
        ));
    }
    out
}

fn container_doc_row(container: &ContainerDocument) -> Vec<String> {
    vec![
        non_empty_or_dash(&container.name),
        non_empty_or_dash(&container.id),
        non_empty_or_dash(&container.image),
        container.status.clone().unwrap_or_else(|| "-".to_string()),
        compose_doc_text(
            container.compose_project.as_deref(),
            container.compose_service.as_deref(),
            container.compose_working_dir.as_deref(),
        ),
        container_doc_networks(&container.networks),
    ]
}

fn excluded_doc_row(range: &ExcludedRangeDocument) -> Vec<String> {
    vec![
        range.address_family.to_ascii_uppercase(),
        range.protocol.to_ascii_uppercase(),
        compact_range_text(range.start, range.end),
        range.port_count.to_string(),
        if range.administered {
            "yes".to_string()
        } else {
            "no".to_string()
        },
    ]
}

// ---------------------------------------------------------------------------
// Diff
// ---------------------------------------------------------------------------

fn diff_meta_pairs(meta: &diff::DiffSnapshotMeta) -> Vec<(String, String)> {
    let mut pairs = vec![
        (
            "Snapshot".to_string(),
            meta.snapshot_name
                .clone()
                .unwrap_or_else(|| "(unnamed)".to_string()),
        ),
        ("Captured".to_string(), meta.generated_at.clone()),
        (
            "Host".to_string(),
            format!("{} ({})", meta.hostname, meta.operating_system),
        ),
        (
            "Scope".to_string(),
            format!(
                "{} | protocol {} | detail {} | all_states {}",
                meta.scope, meta.protocol, meta.detail, meta.all_states
            ),
        ),
        (
            "Docker".to_string(),
            match meta.docker_context.as_deref() {
                Some(context) => format!("{} (context {context})", meta.docker_status),
                None => meta.docker_status.clone(),
            },
        ),
    ];
    if let Some(range) = &meta.requested_range {
        pairs.push((
            "Requested range".to_string(),
            compact_range_text(range.start, range.end),
        ));
    }
    pairs
}

fn render_endpoint_record_styled(record: &EndpointRecord, style: Style) -> String {
    let key = EndpointKey {
        protocol: record.protocol.clone(),
        address_family: record.address_family.clone(),
        local_address: record.local_address.clone(),
        local_port: record.local_port,
    };
    let docker = if record.docker_mappings.is_empty() {
        "none recorded".to_string()
    } else {
        record
            .docker_mappings
            .iter()
            .map(diff::describe_mapping)
            .collect::<Vec<_>>()
            .join("; ")
    };
    let pairs = vec![
        (
            "States".to_string(),
            if record.states.is_empty() {
                "none recorded".to_string()
            } else {
                record.states.join(", ")
            },
        ),
        (
            "Sources".to_string(),
            if record.sources.is_empty() {
                "none recorded".to_string()
            } else {
                record.sources.join(", ")
            },
        ),
        (
            "Processes".to_string(),
            diff::describe_processes(&record.processes),
        ),
        ("Docker".to_string(), docker),
    ];
    let mut out = format!("  {}\n", style.bold(&key.display_endpoint()));
    out.push_str(&labeled_values(&pairs, "    ", style));
    out
}

fn attribute_label(attribute: &str) -> &str {
    match attribute {
        "process" => "Process ownership",
        "state" => "State",
        "source" => "Source",
        "interface" => "Interface",
        "docker_mapping_added" => "Docker mapping added",
        "docker_mapping_removed" => "Docker mapping removed",
        "docker_metadata" => "Docker metadata",
        "container_association" => "Container association",
        other => other,
    }
}

fn render_excluded_change(
    label: &str,
    range: &ExcludedRangeDocument,
    decorate: &dyn Fn(&str) -> String,
) -> String {
    format!(
        "  {} {} {} {} {} ({} port(s), administered={})\n",
        decorate(label),
        range.address_family.to_ascii_uppercase(),
        range.protocol.to_ascii_uppercase(),
        "range",
        compact_range_text(range.start, range.end),
        range.port_count,
        range.administered
    )
}

pub fn render_diff(result: &DiffResult, style: Style) -> String {
    let mut out = String::new();
    out.push_str(&section_heading("SNAPSHOT DIFF", style));
    out.push_str(&key_values(
        &[
            (
                "Before",
                result
                    .before
                    .snapshot_name
                    .clone()
                    .unwrap_or_else(|| "(unnamed)".to_string()),
            ),
            (
                "After",
                result
                    .after
                    .snapshot_name
                    .clone()
                    .unwrap_or_else(|| "(unnamed)".to_string()),
            ),
            (
                "Compatible",
                if result.compatible {
                    "yes".to_string()
                } else {
                    "no - review warnings below".to_string()
                },
            ),
        ],
        "",
        style,
    ));
    out.push('\n');

    out.push_str(&section_heading("BEFORE", style));
    out.push_str(&labeled_values(
        &diff_meta_pairs(&result.before),
        "  ",
        style,
    ));
    out.push('\n');
    out.push_str(&section_heading("AFTER", style));
    out.push_str(&labeled_values(
        &diff_meta_pairs(&result.after),
        "  ",
        style,
    ));
    out.push('\n');

    if !result.warnings.is_empty() {
        out.push_str(&section_heading("WARNINGS", style));
        for warning in &result.warnings {
            out.push_str(&format!(
                "  {} {}\n",
                style.wrap("1;33", "WARNING:"),
                warning
            ));
        }
        out.push('\n');
    }

    out.push_str(&section_heading("NEWLY OCCUPIED", style));
    if result.newly_occupied.is_empty() {
        out.push_str(&style.dim("  (none)"));
        out.push('\n');
    } else {
        for record in &result.newly_occupied {
            out.push_str(&render_endpoint_record_styled(record, style));
        }
    }
    out.push('\n');

    out.push_str(&section_heading("RELEASED", style));
    if result.released.is_empty() {
        out.push_str(&style.dim("  (none)"));
        out.push('\n');
    } else {
        for record in &result.released {
            out.push_str(&render_endpoint_record_styled(record, style));
        }
    }
    out.push('\n');

    out.push_str(&section_heading("CHANGED", style));
    if result.changed.is_empty() {
        out.push_str(&style.dim("  (none)"));
        out.push('\n');
    } else {
        for change in &result.changed {
            out.push_str(&format!(
                "  {}\n",
                style.bold(&change.endpoint.display_endpoint())
            ));
            for attribute in &change.changes {
                let before = attribute.before.as_deref().unwrap_or("(absent)");
                let after = attribute.after.as_deref().unwrap_or("(absent)");
                match (attribute.before.is_some(), attribute.after.is_some()) {
                    (true, false) => out.push_str(&format!(
                        "    {}: {}\n",
                        attribute_label(&attribute.attribute),
                        style.wrap("31", &format!("removed: {before}"))
                    )),
                    (false, true) => out.push_str(&format!(
                        "    {}: {}\n",
                        attribute_label(&attribute.attribute),
                        style.wrap("32", &format!("added: {after}"))
                    )),
                    _ => out.push_str(&format!(
                        "    {}: {} -> {}\n",
                        attribute_label(&attribute.attribute),
                        before,
                        after
                    )),
                }
            }
        }
    }
    out.push('\n');

    out.push_str(&section_heading("EXCLUDED PORT RANGES", style));
    if result.excluded_ranges_added.is_empty() && result.excluded_ranges_removed.is_empty() {
        out.push_str(&style.dim("  No excluded-range changes were detected."));
        out.push('\n');
    } else {
        for range in &result.excluded_ranges_added {
            out.push_str(&render_excluded_change("+ ADDED  ", range, &|text| {
                style.wrap("32", text)
            }));
        }
        for range in &result.excluded_ranges_removed {
            out.push_str(&render_excluded_change("- REMOVED", range, &|text| {
                style.wrap("31", text)
            }));
        }
    }
    out.push('\n');

    let summary = vec![
        (
            "Newly occupied".to_string(),
            result.summary.newly_occupied.to_string(),
        ),
        ("Released".to_string(), result.summary.released.to_string()),
        ("Changed".to_string(), result.summary.changed.to_string()),
        (
            "Excluded ranges added".to_string(),
            result.summary.excluded_added.to_string(),
        ),
        (
            "Excluded ranges removed".to_string(),
            result.summary.excluded_removed.to_string(),
        ),
        ("Warnings".to_string(), result.summary.warnings.to_string()),
        (
            "Changes detected".to_string(),
            if result.has_changes() { "yes" } else { "no" }.to_string(),
        ),
    ];
    out.push_str(&section_heading("SUMMARY", style));
    out.push_str(&labeled_values(&summary, "  ", style));
    out.push('\n');
    out.push_str(&style.dim(
        "Endpoint identity: protocol + address family + local IP address + local port.\n\
         Process ownership, socket state, source, interface, and Docker associations are compared\n\
         as attributes, so a PID change alone is reported as a change rather than as an added or\n\
         released endpoint.",
    ));
    out
}

// ---------------------------------------------------------------------------
// Check / diagnostics
// ---------------------------------------------------------------------------

fn diagnostic_bind_label(diagnostic: &PortDiagnostic) -> String {
    format!(
        "{} {} on {} ({})",
        diagnostic.protocol.as_str(),
        diagnostic.port,
        diagnostic.address,
        family_title(diagnostic.address.family())
    )
}

fn excluded_range_summary(diagnostic: &PortDiagnostic) -> String {
    if let Some(range) = &diagnostic.excluded_range {
        format!(
            "{} {} excluded range {} ({}, {} port(s))",
            family_title(range.family),
            range.protocol.as_str(),
            compact_range_text(range.start, range.end),
            if range.administered {
                "administered/statically reserved"
            } else {
                "reported by Windows"
            },
            u32::from(range.end) - u32::from(range.start) + 1
        )
    } else if let Some(error) = &diagnostic.excluded_query_error {
        format!(
            "lookup failed for {} {}: {error}",
            family_title(diagnostic.address.family()),
            diagnostic.protocol.as_str()
        )
    } else {
        "not covered by a reported Windows excluded range".to_string()
    }
}

pub fn render_check(report: &CheckReport, interfaces: &[NetworkInterface], style: Style) -> String {
    let mut out = String::new();
    out.push_str(&section_heading("PORT DIAGNOSTICS", style));
    let protocols = report
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.protocol.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let requested = report.requested_address.map_or_else(
        || {
            "not specified (probing IPv4 wildcard 0.0.0.0 and IPv6 wildcard :: separately)"
                .to_string()
        },
        |address| address.to_string(),
    );
    let overall = report.overall_status().map_or_else(
        || "UNKNOWN".to_string(),
        |status| status.as_str().to_string(),
    );
    out.push_str(&key_values(
        &[
            ("Port", report.port.to_string()),
            ("Protocols checked", protocols),
            ("Requested address", requested),
            (
                "Checked at",
                format!("{} ({})", report.checked_at_display, report.checked_at_utc),
            ),
            ("Overall status", overall),
        ],
        "",
        style,
    ));
    out.push('\n');

    for (index, diagnostic) in report.diagnostics.iter().enumerate() {
        out.push_str(&format!(
            "{} {}\n",
            style.bold(&format!("[{}]", index + 1)),
            style.bold(&diagnostic_bind_label(diagnostic))
        ));
        let mut pairs: Vec<(String, String)> = vec![
            ("Status".to_string(), diagnostic.status.as_str().to_string()),
            (
                "Status detail".to_string(),
                diagnostic.status_detail.clone(),
            ),
            ("Bind probe".to_string(), diagnostic.probe.describe()),
            (
                "Windows excluded range".to_string(),
                excluded_range_summary(diagnostic),
            ),
        ];
        if let Some((code, message)) = &diagnostic.os_error {
            pairs.push((
                "OS error".to_string(),
                format!("Winsock error {code}: {message}"),
            ));
        }
        if let Some(cause) = &diagnostic.likely_cause {
            pairs.push(("Likely cause".to_string(), cause.clone()));
        }
        pairs.push((
            "Checked at".to_string(),
            diagnostic.checked_at_display.clone(),
        ));
        pairs.push((
            "Point-in-time".to_string(),
            "this check does not reserve the port".to_string(),
        ));
        out.push_str(&labeled_values(&pairs, "  ", style));
        out.push('\n');
    }

    out.push_str(&section_heading("RESULT", style));
    let rows: Vec<Vec<String>> = report
        .diagnostics
        .iter()
        .map(|diagnostic| {
            vec![
                diagnostic.status.as_str().to_string(),
                diagnostic.protocol.as_str().to_string(),
                format!(
                    "{} ({})",
                    diagnostic.address,
                    family_title(diagnostic.address.family())
                ),
                diagnostic.status_detail.clone(),
            ]
        })
        .collect();
    out.push_str(&render_table(
        &["STATUS", "PROTOCOL", "ADDRESS", "DETAIL"],
        &[false, false, false, false],
        &rows,
        style,
        &|column, raw| {
            if column == 0 {
                report
                    .diagnostics
                    .iter()
                    .find(|diagnostic| diagnostic.status.as_str() == raw)
                    .map_or_else(
                        || raw.to_string(),
                        |diagnostic| diagnostic_status_cell(diagnostic.status, style),
                    )
            } else {
                raw.to_string()
            }
        },
    ));
    out.push('\n');

    out.push_str(&section_heading("CONFLICT DETAILS", style));
    let mut any_conflict_detail = false;
    for (index, diagnostic) in report.diagnostics.iter().enumerate() {
        if diagnostic.conflicts.is_empty()
            && diagnostic.cross_family_notes.is_empty()
            && diagnostic.related_docker.is_empty()
        {
            continue;
        }
        any_conflict_detail = true;
        out.push_str(&format!(
            "{} {}\n",
            style.bold(&format!("[{}]", index + 1)),
            diagnostic_bind_label(diagnostic)
        ));
        if diagnostic.conflicts.is_empty() {
            out.push_str(
                &style.dim("  No conflicting Windows socket entries match this requested binding."),
            );
            out.push('\n');
        }
        for (conflict_index, conflict) in diagnostic.conflicts.iter().enumerate() {
            let entry = &conflict.entry;
            let raw_owner = entry
                .process_name
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    entry
                        .pid
                        .map_or_else(|| "unknown process".to_string(), |pid| format!("PID {pid}"))
                });
            let owner = match (entry.process_name.as_deref(), entry.pid) {
                (Some(name), Some(pid)) if !name.trim().is_empty() => {
                    format!("{name} (PID {pid})")
                }
                _ => raw_owner,
            };
            out.push_str(&format!(
                "  {} {} {} - {} {} owns {}; {}\n",
                style.bold(&format!("Conflict {}.{}", index + 1, conflict_index + 1)),
                entry.protocol.as_str(),
                entry.local_endpoint(),
                entry.state.label(),
                owner,
                entry.protocol.as_str(),
                conflict.relation
            ));
            let mut detail_pairs: Vec<(String, String)> = vec![
                (
                    "Address family".to_string(),
                    entry.address_family.as_str().to_string(),
                ),
                (
                    "Endpoint".to_string(),
                    format!("{} {}", entry.protocol.as_str(), entry.local_endpoint()),
                ),
                ("State".to_string(), entry.state.label().into_owned()),
                (
                    "PID".to_string(),
                    entry
                        .pid
                        .map_or_else(|| "-".to_string(), |pid| pid.to_string()),
                ),
                (
                    "Process".to_string(),
                    entry
                        .process_name
                        .clone()
                        .unwrap_or_else(|| "-".to_string()),
                ),
            ];
            if let Some(path) = entry
                .executable_path
                .as_deref()
                .filter(|value| !value.trim().is_empty())
            {
                detail_pairs.push(("Executable path".to_string(), path.to_string()));
            }
            detail_pairs.push((
                "Interface".to_string(),
                describe_interface(interfaces, entry.local_ip),
            ));
            out.push_str(&labeled_values(&detail_pairs, "    ", style));
            for mapping in &entry.docker_mappings {
                out.push_str(&format!(
                    "    {} {}\n",
                    style.dim("Docker:"),
                    docker_mapping_line(mapping)
                ));
            }
        }
        for entry in &diagnostic.cross_family_notes {
            out.push_str(&format!(
                "  {}\n",
                style.dim(&format!(
                    "Other family (not a conflict for this binding): {} {} {}",
                    entry.protocol.as_str(),
                    entry.local_endpoint(),
                    entry.state.label()
                ))
            ));
        }
        for mapping in &diagnostic.related_docker {
            out.push_str(&format!(
                "  {} {}\n",
                style.dim("Related Docker mapping:"),
                docker_mapping_line(mapping)
            ));
        }
        out.push('\n');
    }
    if !any_conflict_detail {
        out.push_str(&style.dim(
            "  No conflicting Windows sockets, other-family bindings, or Docker mappings were found for the requested bindings.",
        ));
        out.push('\n');
    }
    out.push('\n');

    out.push_str(&section_heading("ANALYSIS", style));
    for (index, diagnostic) in report.diagnostics.iter().enumerate() {
        out.push_str(&format!(
            "  {}\n",
            style.bold(&format!(
                "[{}] {}",
                index + 1,
                diagnostic_bind_label(diagnostic)
            ))
        ));
        if diagnostic.analysis.is_empty() {
            out.push_str(&format!("    - {}\n", diagnostic.status_detail));
        } else {
            for line in &diagnostic.analysis {
                out.push_str(&format!("    - {line}\n"));
            }
        }
        if let Some(cause) = &diagnostic.likely_cause {
            out.push_str(&format!("    - Likely cause: {cause}\n"));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "  {}\n\n",
        style.dim(&format!("Note: {POINT_IN_TIME_NOTE}"))
    ));

    out.push_str(&section_heading("RECOMMENDATION", style));
    for (index, diagnostic) in report.diagnostics.iter().enumerate() {
        out.push_str(&format!(
            "  {}\n",
            style.bold(&format!(
                "[{}] {}",
                index + 1,
                diagnostic_bind_label(diagnostic)
            ))
        ));
        if diagnostic.status == DiagnosticStatus::BindableAtCheckTime {
            out.push_str(
                "    No alternative needed: this binding succeeded at check time (not a reservation).\n",
            );
        } else {
            out.push_str(&format!("    {}\n", diagnostic.alternatives_note));
            for alternative in &diagnostic.alternatives {
                out.push_str(&format!(
                    "    - {} {} on {} : {} (probed {}; not reserved)\n",
                    alternative.protocol.as_str(),
                    alternative.port,
                    alternative.address,
                    diagnostic_status_cell(alternative.status, style),
                    alternative.checked_at
                ));
            }
        }
        if let Some(cause) = &diagnostic.likely_cause {
            out.push_str(&format!("    Guidance: {cause}\n"));
        }
        out.push('\n');
    }
    out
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
            container_status: Some("Up 2 hours".to_string()),
            container_ip: None,
            compose_project: None,
            compose_service: None,
            compose_working_dir: None,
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
            interfaces: Vec::new(),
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
