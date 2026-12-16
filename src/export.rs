use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::{DetailLevel, ExportFormat, ExportScope, ProtocolFilter};
use crate::error::AppError;
use crate::model::{
    AddressFamily, DockerMapping, DockerStatus, FreePortsReport, FreeSection, PortEntry, ScanResult,
};
use crate::output::docker_status_text;
use crate::scanner;

const AVAILABILITY_STATEMENT: &str = "\"free\" means not currently bound or published in this snapshot, \
not a guarantee that a port can be bound. Windows excluded port ranges, permissions, and processes \
binding the port between scan and use can still prevent binding.";

const OCCUPIED_CSV_MINIMAL_HEADERS: [&str; 10] = [
    "protocol",
    "local_address",
    "local_port",
    "state",
    "pid",
    "process_name",
    "docker",
    "container_name",
    "container_port",
    "image",
];

const OCCUPIED_CSV_DETAILED_HEADERS: [&str; 21] = [
    "generated_at",
    "hostname",
    "operating_system",
    "protocol",
    "address_family",
    "local_address",
    "local_port",
    "state",
    "remote_address",
    "remote_port",
    "pid",
    "process_name",
    "executable_path",
    "docker",
    "docker_status",
    "docker_context",
    "container_name",
    "container_id",
    "image",
    "container_port",
    "source",
];

const FREE_CSV_MINIMAL_HEADERS: [&str; 5] = [
    "protocol",
    "range_start",
    "range_end",
    "port_count",
    "status",
];

const FREE_CSV_DETAILED_HEADERS: [&str; 14] = [
    "generated_at",
    "hostname",
    "operating_system",
    "docker_status",
    "docker_context",
    "scope",
    "protocol_filter",
    "requested_range",
    "protocol",
    "range_start",
    "range_end",
    "port_count",
    "status",
    "basis",
];

pub fn default_filename(
    scope: ExportScope,
    detail: DetailLevel,
    format: ExportFormat,
    file_stamp: &str,
) -> String {
    format!(
        "portscope-{}-{}-{}.{}",
        scope.as_str(),
        detail.as_str(),
        file_stamp,
        format.extension()
    )
}

pub fn resolve_output_path(output: Option<&Path>, default_name: &str) -> PathBuf {
    match output {
        None => PathBuf::from(default_name),
        Some(path) => {
            let text = path.as_os_str().to_string_lossy();
            let directory_hint = path.is_dir() || text.ends_with('/') || text.ends_with('\\');
            if directory_hint {
                path.join(default_name)
            } else {
                path.to_path_buf()
            }
        }
    }
}

pub fn write_export(path: &Path, content: &str) -> Result<(), AppError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|error| {
            AppError::io(
                format!("failed to create output directory '{}'", parent.display()),
                error,
            )
        })?;
    }
    fs::write(path, content.as_bytes())
        .map_err(|error| AppError::io(format!("failed to write '{}'", path.display()), error))
}

pub fn render_occupied_export(
    scan: &ScanResult,
    format: ExportFormat,
    detail: DetailLevel,
    filter: ProtocolFilter,
    all_states: bool,
) -> Result<String, AppError> {
    let entries = scanner::filter_occupied(scan, filter, all_states);
    let flat = flatten_entries(&entries);

    match (format, detail) {
        (ExportFormat::Txt, DetailLevel::Minimal) => {
            Ok(render_occupied_txt_minimal(filter, all_states, &flat))
        }
        (ExportFormat::Txt, DetailLevel::Detailed) => Ok(render_occupied_txt_detailed(
            scan, filter, all_states, &entries,
        )),
        (ExportFormat::Md, DetailLevel::Minimal) => {
            Ok(render_occupied_md_minimal(filter, all_states, &flat))
        }
        (ExportFormat::Md, DetailLevel::Detailed) => {
            Ok(render_occupied_md_detailed(scan, filter, all_states, &flat))
        }
        (ExportFormat::Csv, DetailLevel::Minimal) => {
            let rows: Vec<Vec<String>> = flat.iter().map(csv_occupied_minimal_row).collect();
            write_csv(&OCCUPIED_CSV_MINIMAL_HEADERS, &rows)
        }
        (ExportFormat::Csv, DetailLevel::Detailed) => {
            let rows: Vec<Vec<String>> = flat
                .iter()
                .map(|item| csv_occupied_detailed_row(scan, item))
                .collect();
            write_csv(&OCCUPIED_CSV_DETAILED_HEADERS, &rows)
        }
        (ExportFormat::Json, _) => {
            let excluded = crate::reserved::collect_excluded_ports_for(filter);
            render_occupied_json(scan, detail, filter, all_states, &excluded)
        }
    }
}

pub fn render_occupied_json(
    scan: &ScanResult,
    detail: DetailLevel,
    filter: ProtocolFilter,
    all_states: bool,
    excluded: &crate::model::ExcludedPorts,
) -> Result<String, AppError> {
    let entries = scanner::filter_occupied(scan, filter, all_states);
    let document = crate::schema::build_document(
        scan,
        &crate::schema::DocumentOptions {
            document_type: "export",
            snapshot_name: None,
            scope: "occupied",
            protocol: filter,
            detail,
            all_states,
            requested_range: None,
            entries: &entries,
            free_ranges: None,
            excluded,
        },
    );
    crate::schema::to_json_pretty(&document)
}

pub fn render_free_json(
    scan: &ScanResult,
    report: &FreePortsReport,
    detail: DetailLevel,
    filter: ProtocolFilter,
    excluded: &crate::model::ExcludedPorts,
) -> Result<String, AppError> {
    let document = crate::schema::build_document(
        scan,
        &crate::schema::DocumentOptions {
            document_type: "export",
            snapshot_name: None,
            scope: "free",
            protocol: filter,
            detail,
            all_states: false,
            requested_range: Some(report.requested_range),
            entries: &[],
            free_ranges: Some(report),
            excluded,
        },
    );
    crate::schema::to_json_pretty(&document)
}

pub fn render_free_export(
    scan: &ScanResult,
    report: &FreePortsReport,
    format: ExportFormat,
    detail: DetailLevel,
    filter: ProtocolFilter,
) -> Result<String, AppError> {
    match (format, detail) {
        (ExportFormat::Txt, DetailLevel::Minimal) => Ok(render_free_txt_minimal(report, filter)),
        (ExportFormat::Txt, DetailLevel::Detailed) => {
            Ok(render_free_txt_detailed(scan, report, filter))
        }
        (ExportFormat::Md, DetailLevel::Minimal) => Ok(render_free_md_minimal(report, filter)),
        (ExportFormat::Md, DetailLevel::Detailed) => {
            Ok(render_free_md_detailed(scan, report, filter))
        }
        (ExportFormat::Csv, DetailLevel::Minimal) => {
            let rows: Vec<Vec<String>> = report
                .sections
                .iter()
                .flat_map(|section| {
                    section.ranges.iter().map(move |range| {
                        vec![
                            section.protocol.lower().to_string(),
                            range.start.to_string(),
                            range.end.to_string(),
                            range.port_count().to_string(),
                            "not_currently_bound".to_string(),
                        ]
                    })
                })
                .collect();
            write_csv(&FREE_CSV_MINIMAL_HEADERS, &rows)
        }
        (ExportFormat::Csv, DetailLevel::Detailed) => {
            let basis = format!(
                "{}; not a bindability guarantee",
                scan.docker.basis_description()
            );
            let docker_context = scan.docker.context.clone().unwrap_or_default();
            let rows: Vec<Vec<String>> = report
                .sections
                .iter()
                .flat_map(|section| {
                    let basis = basis.clone();
                    let docker_context = docker_context.clone();
                    section.ranges.iter().map(move |range| {
                        vec![
                            scan.system.generated_at.clone(),
                            scan.system.hostname.clone(),
                            scan.system.operating_system.clone(),
                            docker_status_token(scan.docker.status).to_string(),
                            docker_context.clone(),
                            "free".to_string(),
                            filter_token(filter).to_string(),
                            report.requested_range.to_string(),
                            section.protocol.lower().to_string(),
                            range.start.to_string(),
                            range.end.to_string(),
                            range.port_count().to_string(),
                            "not_currently_bound".to_string(),
                            basis.clone(),
                        ]
                    })
                })
                .collect();
            write_csv(&FREE_CSV_DETAILED_HEADERS, &rows)
        }
        (ExportFormat::Json, _) => {
            let excluded = crate::reserved::collect_excluded_ports_for(filter);
            render_free_json(scan, report, detail, filter, &excluded)
        }
    }
}

struct FlatEntry<'a> {
    entry: &'a PortEntry,
    mapping: Option<&'a DockerMapping>,
}

fn flatten_entries<'a>(entries: &[&'a PortEntry]) -> Vec<FlatEntry<'a>> {
    let mut flat = Vec::new();
    for entry in entries {
        if entry.docker_mappings.is_empty() {
            flat.push(FlatEntry {
                entry,
                mapping: None,
            });
        } else {
            for mapping in &entry.docker_mappings {
                flat.push(FlatEntry {
                    entry,
                    mapping: Some(mapping),
                });
            }
        }
    }
    flat
}

fn render_occupied_txt_minimal(
    filter: ProtocolFilter,
    all_states: bool,
    flat: &[FlatEntry<'_>],
) -> String {
    let mut out = String::new();
    out.push_str("PORTSCOPE - OCCUPIED PORTS\n");
    out.push_str(&format!(
        "Protocol filter: {} | View: {}\n\n",
        filter.label(),
        occupied_view_description(all_states)
    ));
    let headers = [
        "PROTO",
        "LOCAL ADDRESS",
        "STATE",
        "PID",
        "PROCESS",
        "DOCKER",
        "CONTAINER",
        "CONTAINER PORT",
        "IMAGE",
    ];
    let rows: Vec<Vec<String>> = flat.iter().map(occupied_minimal_display_row).collect();
    out.push_str(&pipe_table(&headers, &rows));
    out
}

fn render_occupied_txt_detailed(
    scan: &ScanResult,
    filter: ProtocolFilter,
    all_states: bool,
    entries: &[&PortEntry],
) -> String {
    let mut out = String::new();
    out.push_str("PORTSCOPE REPORT - OCCUPIED PORTS (DETAILED)\n\n");
    out.push_str(&txt_fields(
        &[
            ("Generated", scan.system.generated_at.clone()),
            ("Hostname", scan.system.hostname.clone()),
            ("Operating system", scan.system.operating_system.clone()),
            ("Scope", "occupied".to_string()),
            ("Protocol filter", filter.label().to_string()),
            ("Detail", "detailed".to_string()),
            ("View", occupied_view_description(all_states).to_string()),
            ("Docker", docker_status_text(&scan.docker)),
            ("Basis", scan.docker.basis_description()),
            ("Entries", entries.len().to_string()),
        ],
        "",
    ));
    out.push('\n');

    if entries.is_empty() {
        out.push_str("(no matching occupied ports)\n");
        return out;
    }

    for (index, entry) in entries.iter().enumerate() {
        out.push_str(&format!(
            "[{}] {} {}\n",
            index + 1,
            entry.protocol.as_str(),
            safe_required(&entry.local_endpoint())
        ));
        let remote = entry
            .remote_endpoint()
            .map_or_else(|| "-".to_string(), |value| safe_required(&value));
        let docker_summary = match entry.docker_mappings.len() {
            0 => "no".to_string(),
            1 => "yes (1 mapping)".to_string(),
            count => format!("yes ({count} mappings)"),
        };
        out.push_str(&txt_fields(
            &[
                ("Local port", entry.local_port.to_string()),
                ("Address family", entry.address_family.as_str().to_string()),
                ("State", entry.state.label().into_owned()),
                ("Remote", remote),
                (
                    "PID",
                    entry
                        .pid
                        .map_or_else(|| "-".to_string(), |pid| pid.to_string()),
                ),
                ("Process", safe_or_dash(entry.process_name.as_deref())),
                (
                    "Executable path",
                    safe_or_dash(entry.executable_path.as_deref()),
                ),
                ("Docker", docker_summary),
                ("Source", entry.source.as_str().to_string()),
            ],
            "",
        ));

        for (mapping_index, mapping) in entry.docker_mappings.iter().enumerate() {
            if entry.docker_mappings.len() == 1 {
                out.push_str("Docker mapping:\n");
            } else {
                out.push_str(&format!("Docker mapping {}:\n", mapping_index + 1));
            }
            out.push_str(&txt_fields(
                &[
                    ("Context", safe_or_dash(mapping.context.as_deref())),
                    ("Container", safe_required(&mapping.container_name)),
                    ("Container ID", safe_required(&mapping.container_id)),
                    ("Image", safe_required(&mapping.image)),
                    (
                        "Ports",
                        format!(
                            "{} -> {}/{}",
                            mapping.host_endpoint(),
                            mapping.container_port,
                            mapping.protocol.lower()
                        ),
                    ),
                ],
                "  ",
            ));
        }

        if index + 1 < entries.len() {
            out.push('\n');
        }
    }
    out
}

fn render_occupied_md_minimal(
    filter: ProtocolFilter,
    all_states: bool,
    flat: &[FlatEntry<'_>],
) -> String {
    let mut out = String::new();
    out.push_str("# Portscope Report - Occupied Ports\n\n");
    out.push_str(&format!(
        "Protocol filter: {} | View: {}\n\n",
        filter.label(),
        occupied_view_description(all_states)
    ));
    let headers = [
        "Protocol",
        "Local address",
        "State",
        "PID",
        "Process",
        "Docker",
        "Container",
        "Container port",
        "Image",
    ];
    let rows: Vec<Vec<String>> = flat.iter().map(occupied_minimal_display_row).collect();
    out.push_str(&markdown_table(&headers, &rows));
    if rows.is_empty() {
        out.push_str("\n_No matching occupied ports._\n");
    }
    out
}

fn render_occupied_md_detailed(
    scan: &ScanResult,
    filter: ProtocolFilter,
    all_states: bool,
    flat: &[FlatEntry<'_>],
) -> String {
    let mut out = String::new();
    out.push_str("# Portscope Report - Occupied Ports\n\n");
    out.push_str(&md_metadata(&[
        ("Generated at", scan.system.generated_at.clone()),
        ("Hostname", scan.system.hostname.clone()),
        ("Operating system", scan.system.operating_system.clone()),
        ("Scope", "occupied".to_string()),
        ("Protocol filter", filter.label().to_string()),
        ("Detail", "detailed".to_string()),
        ("View", occupied_view_description(all_states).to_string()),
        ("Docker", docker_status_text(&scan.docker)),
        ("Basis", scan.docker.basis_description()),
        ("Entries", flat.len().to_string()),
    ]));
    out.push_str("\n## Occupied Entries\n\n");

    let headers = [
        "Protocol",
        "Family",
        "Local address",
        "Remote address",
        "State",
        "PID",
        "Process",
        "Executable path",
        "Docker",
        "Container",
        "Container ID",
        "Image",
        "Host endpoint",
        "Container port",
        "Context",
        "Source",
    ];
    let rows: Vec<Vec<String>> = flat
        .iter()
        .map(|item| occupied_detailed_display_row(scan, item))
        .collect();
    out.push_str(&markdown_table(&headers, &rows));
    if rows.is_empty() {
        out.push_str("\n_No matching occupied ports._\n");
    }
    out
}

fn render_free_txt_minimal(report: &FreePortsReport, filter: ProtocolFilter) -> String {
    let mut out = String::new();
    out.push_str("PORTSCOPE - AVAILABLE PORTS\n");
    out.push_str(&format!(
        "Requested range: {} | Protocol filter: {}\n\n",
        report.requested_range,
        filter.label()
    ));
    let headers = ["PROTO", "RANGE", "PORT COUNT"];
    let rows: Vec<Vec<String>> = report
        .sections
        .iter()
        .flat_map(|section| {
            section.ranges.iter().map(move |range| {
                vec![
                    section.protocol.as_str().to_string(),
                    range.compact(),
                    range.port_count().to_string(),
                ]
            })
        })
        .collect();
    out.push_str(&pipe_table(&headers, &rows));
    if rows.is_empty() {
        out.push_str("\n(no ports in the requested range are currently free)\n");
    }
    out.push('\n');
    out.push_str(&format!("Note: {AVAILABILITY_STATEMENT}\n"));
    out
}

fn render_free_txt_detailed(
    scan: &ScanResult,
    report: &FreePortsReport,
    filter: ProtocolFilter,
) -> String {
    let mut out = String::new();
    out.push_str("PORTSCOPE REPORT - AVAILABLE PORTS (DETAILED)\n\n");
    out.push_str(&txt_fields(
        &[
            ("Generated", scan.system.generated_at.clone()),
            ("Hostname", scan.system.hostname.clone()),
            ("Operating system", scan.system.operating_system.clone()),
            ("Scope", "free".to_string()),
            ("Protocol filter", filter.label().to_string()),
            ("Detail", "detailed".to_string()),
            ("Requested range", report.requested_range.to_string()),
            ("Docker", docker_status_text(&scan.docker)),
            ("Basis", scan.docker.basis_description()),
        ],
        "",
    ));
    out.push('\n');

    for section in &report.sections {
        out.push_str(&format!(
            "{} - NOT CURRENTLY BOUND\n",
            section.protocol.as_str()
        ));
        out.push_str(&txt_fields(
            &[
                (
                    "Free ports",
                    format!(
                        "{} of {}",
                        section.free_port_count,
                        report.requested_range.port_count()
                    ),
                ),
                ("Ranges", section.ranges.len().to_string()),
            ],
            "",
        ));
        if section.ranges.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for range in &section.ranges {
                out.push_str(&format!("  {}\n", range.compact()));
            }
        }
        out.push('\n');
    }

    out.push_str(&format!("Note: {AVAILABILITY_STATEMENT}\n"));
    out
}

fn render_free_md_minimal(report: &FreePortsReport, filter: ProtocolFilter) -> String {
    let mut out = String::new();
    out.push_str("# Portscope Report - Available Ports\n\n");
    out.push_str(&format!(
        "Requested range: {} | Protocol filter: {}\n\n",
        report.requested_range,
        filter.label()
    ));
    out.push_str(&format!("**Availability:** {AVAILABILITY_STATEMENT}\n\n"));
    let requested_len = report.requested_range.port_count();
    for section in &report.sections {
        out.push_str(&free_md_section(section, requested_len, false));
    }
    out
}

fn render_free_md_detailed(
    scan: &ScanResult,
    report: &FreePortsReport,
    filter: ProtocolFilter,
) -> String {
    let mut out = String::new();
    out.push_str("# Portscope Report - Available Ports\n\n");
    out.push_str(&md_metadata(&[
        ("Generated at", scan.system.generated_at.clone()),
        ("Hostname", scan.system.hostname.clone()),
        ("Operating system", scan.system.operating_system.clone()),
        ("Scope", "free".to_string()),
        ("Protocol filter", filter.label().to_string()),
        ("Detail", "detailed".to_string()),
        ("Requested range", report.requested_range.to_string()),
        ("Docker", docker_status_text(&scan.docker)),
        ("Basis", scan.docker.basis_description()),
    ]));
    out.push('\n');
    out.push_str(&format!("**Availability:** {AVAILABILITY_STATEMENT}\n\n"));
    let requested_len = report.requested_range.port_count();
    for section in &report.sections {
        out.push_str(&free_md_section(section, requested_len, true));
    }
    out
}

fn free_md_section(section: &FreeSection, requested_count: u32, detailed: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "## {} - Not Currently Bound\n\n",
        section.protocol.as_str()
    ));
    if detailed {
        out.push_str(&format!(
            "- Free ports: {} of {}\n- Ranges: {}\n\n",
            section.free_port_count,
            requested_count,
            section.ranges.len()
        ));
    }
    let headers = ["Range", "Start port", "End port", "Port count"];
    let rows: Vec<Vec<String>> = section
        .ranges
        .iter()
        .map(|range| {
            vec![
                range.compact(),
                range.start.to_string(),
                range.end.to_string(),
                range.port_count().to_string(),
            ]
        })
        .collect();
    out.push_str(&markdown_table(&headers, &rows));
    if rows.is_empty() {
        out.push_str("\n_No ports in the requested range are currently free._\n");
    }
    out.push('\n');
    out
}

fn occupied_view_description(all_states: bool) -> &'static str {
    if all_states {
        "all TCP states and bound UDP sockets, plus Docker-published ports"
    } else {
        "TCP listeners and bound UDP sockets, plus Docker-published ports"
    }
}

fn occupied_minimal_display_row(flat: &FlatEntry<'_>) -> Vec<String> {
    let entry = flat.entry;
    vec![
        entry.protocol.as_str().to_string(),
        entry.local_endpoint(),
        entry.state.label().into_owned(),
        entry.pid.map_or_else(String::new, |pid| pid.to_string()),
        entry.process_name.clone().unwrap_or_default(),
        yes_no(flat.mapping.is_some()).to_string(),
        flat.mapping
            .map(|mapping| mapping.container_name.clone())
            .unwrap_or_default(),
        flat.mapping
            .map(|mapping| mapping.container_port.to_string())
            .unwrap_or_default(),
        flat.mapping
            .map(|mapping| mapping.image.clone())
            .unwrap_or_default(),
    ]
}

fn occupied_detailed_display_row(scan: &ScanResult, flat: &FlatEntry<'_>) -> Vec<String> {
    let entry = flat.entry;
    let mapping = flat.mapping;
    let mapping_context = mapping.and_then(|item| {
        item.context
            .clone()
            .filter(|value| !value.is_empty())
            .or_else(|| scan.docker.context.clone())
    });
    vec![
        entry.protocol.as_str().to_string(),
        entry.address_family.as_str().to_string(),
        entry.local_endpoint(),
        entry.remote_endpoint().unwrap_or_default(),
        entry.state.label().into_owned(),
        entry.pid.map_or_else(String::new, |pid| pid.to_string()),
        entry.process_name.clone().unwrap_or_default(),
        entry.executable_path.clone().unwrap_or_default(),
        yes_no(mapping.is_some()).to_string(),
        mapping
            .map(|item| item.container_name.clone())
            .unwrap_or_default(),
        mapping
            .map(|item| item.container_id.clone())
            .unwrap_or_default(),
        mapping.map(|item| item.image.clone()).unwrap_or_default(),
        mapping.map(|item| item.host_endpoint()).unwrap_or_default(),
        mapping
            .map(|item| item.container_port.to_string())
            .unwrap_or_default(),
        mapping_context.unwrap_or_default(),
        entry.source.as_str().to_string(),
    ]
}

fn csv_occupied_minimal_row(flat: &FlatEntry<'_>) -> Vec<String> {
    let entry = flat.entry;
    let mapping = flat.mapping;
    vec![
        entry.protocol.lower().to_string(),
        entry.local_ip_text(),
        entry.local_port.to_string(),
        entry.state.label().into_owned(),
        entry.pid.map_or_else(String::new, |pid| pid.to_string()),
        entry.process_name.clone().unwrap_or_default(),
        yes_no(mapping.is_some()).to_string(),
        mapping
            .map(|item| item.container_name.clone())
            .unwrap_or_default(),
        mapping
            .map(|item| item.container_port.to_string())
            .unwrap_or_default(),
        mapping.map(|item| item.image.clone()).unwrap_or_default(),
    ]
}

fn csv_occupied_detailed_row(scan: &ScanResult, flat: &FlatEntry<'_>) -> Vec<String> {
    let entry = flat.entry;
    let mapping = flat.mapping;
    let mapping_context = mapping.and_then(|item| item.context.clone());
    vec![
        scan.system.generated_at.clone(),
        scan.system.hostname.clone(),
        scan.system.operating_system.clone(),
        entry.protocol.lower().to_string(),
        family_token(entry.address_family).to_string(),
        entry.local_ip_text(),
        entry.local_port.to_string(),
        entry.state.label().into_owned(),
        entry.remote_ip_text().unwrap_or_default(),
        entry
            .remote_port
            .map_or_else(String::new, |port| port.to_string()),
        entry.pid.map_or_else(String::new, |pid| pid.to_string()),
        entry.process_name.clone().unwrap_or_default(),
        entry.executable_path.clone().unwrap_or_default(),
        yes_no(mapping.is_some()).to_string(),
        docker_status_token(scan.docker.status).to_string(),
        mapping_context
            .or_else(|| scan.docker.context.clone())
            .unwrap_or_default(),
        mapping
            .map(|item| item.container_name.clone())
            .unwrap_or_default(),
        mapping
            .map(|item| item.container_id.clone())
            .unwrap_or_default(),
        mapping.map(|item| item.image.clone()).unwrap_or_default(),
        mapping
            .map(|item| item.container_port.to_string())
            .unwrap_or_default(),
        entry.source.as_str().to_string(),
    ]
}

fn write_csv(headers: &[&str], rows: &[Vec<String>]) -> Result<String, AppError> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .quote_style(csv::QuoteStyle::Necessary)
        .from_writer(Vec::new());
    writer
        .write_record(headers)
        .map_err(|error| AppError::message(format!("failed to build CSV header: {error}")))?;
    for row in rows {
        writer
            .write_record(row)
            .map_err(|error| AppError::message(format!("failed to build CSV row: {error}")))?;
    }
    let bytes = writer
        .into_inner()
        .map_err(|error| AppError::message(format!("failed to finalize CSV output: {error}")))?;
    String::from_utf8(bytes)
        .map_err(|error| AppError::message(format!("CSV output was not valid UTF-8: {error}")))
}

fn pipe_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    out.push_str(&headers.join(" | "));
    out.push('\n');
    for row in rows {
        let cells: Vec<String> = row.iter().map(|cell| plain_cell(cell)).collect();
        out.push_str(&cells.join(" | "));
        out.push('\n');
    }
    out
}

fn markdown_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    out.push_str("| ");
    out.push_str(&headers.join(" | "));
    out.push_str(" |\n| ");
    out.push_str(
        &headers
            .iter()
            .map(|_| "---")
            .collect::<Vec<_>>()
            .join(" | "),
    );
    out.push_str(" |\n");
    for row in rows {
        let cells: Vec<String> = row.iter().map(|cell| markdown_cell(cell)).collect();
        out.push_str("| ");
        out.push_str(&cells.join(" | "));
        out.push_str(" |\n");
    }
    out
}

fn txt_fields(pairs: &[(&str, String)], indent: &str) -> String {
    let width = pairs
        .iter()
        .map(|(key, _)| key.chars().count())
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (key, value) in pairs {
        out.push_str(indent);
        out.push_str(&format!("{key:<width$} : {}\n", clean_text(value)));
    }
    out
}

fn md_metadata(pairs: &[(&str, String)]) -> String {
    let mut out = String::new();
    for (key, value) in pairs {
        out.push_str(&format!("- {key}: {}\n", clean_text(value)));
    }
    out
}

fn plain_cell(value: &str) -> String {
    let cleaned = clean_text(value).replace('|', "\\|");
    if cleaned.is_empty() {
        "-".to_string()
    } else {
        cleaned
    }
}

fn markdown_cell(value: &str) -> String {
    let cleaned = clean_text(value).replace('|', "\\|");
    if cleaned.is_empty() {
        "-".to_string()
    } else {
        cleaned
    }
}

fn clean_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;
    for ch in value.chars() {
        if ch.is_control() || ch.is_whitespace() {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

fn safe_required(value: &str) -> String {
    let cleaned = clean_text(value);
    if cleaned.is_empty() {
        "-".to_string()
    } else {
        cleaned
    }
}

fn safe_or_dash(value: Option<&str>) -> String {
    let cleaned = value.map(clean_text).unwrap_or_default();
    if cleaned.is_empty() {
        "-".to_string()
    } else {
        cleaned
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn family_token(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "ipv4",
        AddressFamily::Ipv6 => "ipv6",
    }
}

fn filter_token(filter: ProtocolFilter) -> &'static str {
    match filter {
        ProtocolFilter::Tcp => "tcp",
        ProtocolFilter::Udp => "udp",
        ProtocolFilter::Both => "both",
    }
}

fn docker_status_token(status: DockerStatus) -> &'static str {
    match status {
        DockerStatus::Running => "running",
        DockerStatus::Unavailable => "unavailable",
        DockerStatus::Disabled => "disabled",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        DockerMapping, DockerSnapshot, EntrySource, PortEntry, PortRange, Protocol, SocketState,
        SystemInfo,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicU32, Ordering};

    static TEMP_COUNTER: AtomicU32 = AtomicU32::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let unique = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "portscope-export-test-{}-{}-{}",
            std::process::id(),
            unique,
            label
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn test_system() -> SystemInfo {
        SystemInfo {
            hostname: "TEST-PC".to_string(),
            operating_system: "Windows 11 Test".to_string(),
            generated_at: "2026-12-16T12:00:00+00:00".to_string(),
            generated_at_display: "2026-12-16 12:00:00 +00:00".to_string(),
            file_stamp: "20261216-120000".to_string(),
        }
    }

    fn mapping(host_ip: IpAddr, host_port: u16, container_port: u16, name: &str) -> DockerMapping {
        DockerMapping {
            context: Some("kiri".to_string()),
            container_name: name.to_string(),
            container_id: format!("{name}-0123456789abcdef0123456789abcdef"),
            image: format!("{name}:1.0"),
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

    fn sample_scan() -> ScanResult {
        let mut docker_socket = PortEntry {
            protocol: Protocol::Tcp,
            address_family: AddressFamily::Ipv4,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_scope_id: 0,
            local_port: 5433,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state: SocketState::Listening,
            pid: Some(12480),
            process_name: Some("com.docker.backend.exe".to_string()),
            executable_path: Some(
                r"C:\Program Files\Docker\Docker\resources\bin\com.docker.backend.exe".to_string(),
            ),
            docker_mappings: vec![mapping(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                5433,
                5432,
                "postgres18-dev",
            )],
            source: EntrySource::Windows,
        };
        docker_socket.process_name = Some("com.docker.backend.exe".to_string());

        let plain_listener = PortEntry {
            protocol: Protocol::Tcp,
            address_family: AddressFamily::Ipv4,
            local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_scope_id: 0,
            local_port: 5432,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state: SocketState::Listening,
            pid: Some(8768),
            process_name: Some("postgres.exe".to_string()),
            executable_path: Some(r"C:\Program Files\PostgreSQL\17\bin\postgres.exe".to_string()),
            docker_mappings: Vec::new(),
            source: EntrySource::Windows,
        };

        let multi_listener = PortEntry {
            protocol: Protocol::Tcp,
            address_family: AddressFamily::Ipv4,
            local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_scope_id: 0,
            local_port: 8080,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state: SocketState::Listening,
            pid: Some(2222),
            process_name: Some("proxy, \"edge\"".to_string()),
            executable_path: Some(r"C:\Tools\edge, proxy\edge.exe".to_string()),
            docker_mappings: vec![
                mapping(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080, 80, "web-a"),
                mapping(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080, 81, "web-b"),
            ],
            source: EntrySource::Windows,
        };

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
            docker_mappings: vec![mapping(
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

        ScanResult {
            system: test_system(),
            docker: DockerSnapshot::running(
                Some("kiri".to_string()),
                vec![
                    mapping(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        5433,
                        5432,
                        "postgres18-dev",
                    ),
                    mapping(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080, 80, "web-a"),
                    mapping(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080, 81, "web-b"),
                    mapping(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3333, 80, "drawdb-app"),
                ],
            ),
            entries: vec![
                published,
                multi_listener,
                docker_socket,
                established,
                plain_listener,
                udp,
            ],
            interfaces: Vec::new(),
        }
    }

    fn parse_csv(content: &str) -> (Vec<String>, Vec<Vec<String>>) {
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(true)
            .from_reader(content.as_bytes());
        let headers: Vec<String> = reader
            .headers()
            .unwrap()
            .iter()
            .map(str::to_string)
            .collect();
        let rows: Vec<Vec<String>> = reader
            .records()
            .map(|record| {
                record
                    .unwrap()
                    .iter()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect();
        (headers, rows)
    }

    #[test]
    fn default_filename_and_output_resolution() {
        assert_eq!(
            default_filename(
                ExportScope::Occupied,
                DetailLevel::Detailed,
                ExportFormat::Md,
                "20261216-120000"
            ),
            "portscope-occupied-detailed-20261216-120000.md"
        );
        assert_eq!(
            default_filename(
                ExportScope::Free,
                DetailLevel::Minimal,
                ExportFormat::Csv,
                "20261216-120000"
            ),
            "portscope-free-minimal-20261216-120000.csv"
        );

        assert_eq!(
            resolve_output_path(None, "default.md"),
            PathBuf::from("default.md")
        );
        assert_eq!(
            resolve_output_path(Some(Path::new("reports/ports.csv")), "default.md"),
            PathBuf::from("reports/ports.csv")
        );
        assert_eq!(
            resolve_output_path(Some(Path::new("reports/")), "default.md"),
            PathBuf::from("reports/default.md")
        );

        let dir = temp_dir("resolve");
        let resolved = resolve_output_path(Some(&dir), "default.md");
        assert_eq!(resolved, dir.join("default.md"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_export_creates_parent_directories_and_preserves_utf8() {
        let dir = temp_dir("write");
        let target = dir.join("nested").join("report.md");
        let content = "# Report\n\nCafé – 東京\n";
        write_export(&target, content).unwrap();
        let bytes = fs::read(&target).unwrap();
        assert_eq!(bytes, content.as_bytes());
        assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn csv_occupied_minimal_is_header_first_with_stable_columns() {
        let scan = sample_scan();
        let content = render_occupied_export(
            &scan,
            ExportFormat::Csv,
            DetailLevel::Minimal,
            ProtocolFilter::Tcp,
            false,
        )
        .unwrap();

        assert!(!content.starts_with('\u{feff}'));
        assert!(!content.contains('\r'));
        assert_eq!(
            content.lines().next().unwrap(),
            "protocol,local_address,local_port,state,pid,process_name,docker,container_name,container_port,image"
        );

        let (headers, rows) = parse_csv(&content);
        assert_eq!(headers, OCCUPIED_CSV_MINIMAL_HEADERS.to_vec());
        // 3333 (docker-only), 5432, 5433, 8080 x2 mappings = 5 rows; 50000 and UDP 5353 excluded.
        assert_eq!(rows.len(), 5);
        assert!(rows.iter().all(|row| row[0] == "tcp"));
        assert!(!rows.iter().any(|row| row[2] == "50000"));
        assert!(!rows.iter().any(|row| row[0] == "udp"));

        let postgres = rows.iter().find(|row| row[2] == "5433").unwrap();
        assert_eq!(postgres[1], "127.0.0.1");
        assert_eq!(postgres[3], "LISTENING");
        assert_eq!(postgres[4], "12480");
        assert_eq!(postgres[5], "com.docker.backend.exe");
        assert_eq!(postgres[6], "yes");
        assert_eq!(postgres[7], "postgres18-dev");
        assert_eq!(postgres[8], "5432");
        assert_eq!(postgres[9], "postgres18-dev:1.0");

        let web_rows: Vec<&Vec<String>> = rows.iter().filter(|row| row[2] == "8080").collect();
        assert_eq!(web_rows.len(), 2);
        assert_eq!(web_rows[0][7], "web-a");
        assert_eq!(web_rows[1][7], "web-b");
        assert_eq!(web_rows[0][5], "proxy, \"edge\"");

        let plain = rows.iter().find(|row| row[2] == "5432").unwrap();
        assert_eq!(plain[6], "no");
        assert_eq!(plain[7], "");
        assert_eq!(plain[8], "");
        assert_eq!(plain[9], "");

        let published = rows.iter().find(|row| row[2] == "3333").unwrap();
        assert_eq!(published[3], "PUBLISHED");
        assert_eq!(published[4], "");
        assert_eq!(published[5], "");
        assert_eq!(published[6], "yes");
        assert_eq!(published[7], "drawdb-app");

        // csv crate must quote values containing commas/quotes.
        assert!(content.contains("\"proxy, \"\"edge\"\"\""));
    }

    #[test]
    fn csv_occupied_detailed_includes_metadata_remote_and_docker_fields() {
        let scan = sample_scan();
        let content = render_occupied_export(
            &scan,
            ExportFormat::Csv,
            DetailLevel::Detailed,
            ProtocolFilter::Both,
            true,
        )
        .unwrap();
        let (headers, rows) = parse_csv(&content);
        assert_eq!(headers, OCCUPIED_CSV_DETAILED_HEADERS.to_vec());
        assert_eq!(headers.len(), 21);
        // all entries flattened per mapping: 1 + 1 + 2 + 1 + 1 + 1 = 7 rows
        assert_eq!(rows.len(), 7);

        let column = |name: &str| headers.iter().position(|h| h == name).unwrap();

        let established = rows
            .iter()
            .find(|row| row[column("local_port")] == "50000")
            .unwrap();
        assert_eq!(
            established[column("generated_at")],
            "2026-12-16T12:00:00+00:00"
        );
        assert_eq!(established[column("hostname")], "TEST-PC");
        assert_eq!(established[column("operating_system")], "Windows 11 Test");
        assert_eq!(established[column("remote_address")], "203.0.113.5");
        assert_eq!(established[column("remote_port")], "443");
        assert_eq!(established[column("docker")], "no");
        assert_eq!(established[column("docker_status")], "running");
        assert_eq!(established[column("docker_context")], "kiri");
        assert_eq!(established[column("container_name")], "");
        assert_eq!(established[column("source")], "windows");

        let udp = rows
            .iter()
            .find(|row| row[column("protocol")] == "udp")
            .unwrap();
        assert_eq!(udp[column("address_family")], "ipv6");
        assert_eq!(udp[column("local_address")], "::1");
        assert_eq!(udp[column("state")], "BOUND");
        assert_eq!(udp[column("executable_path")], "");

        let postgres = rows
            .iter()
            .find(|row| row[column("local_port")] == "5433")
            .unwrap();
        assert_eq!(postgres[column("docker")], "yes");
        assert_eq!(postgres[column("container_name")], "postgres18-dev");
        assert_eq!(
            postgres[column("container_id")],
            "postgres18-dev-0123456789abcdef0123456789abcdef"
        );
        assert_eq!(postgres[column("image")], "postgres18-dev:1.0");
        assert_eq!(postgres[column("container_port")], "5432");
        assert_eq!(
            postgres[column("executable_path")],
            r"C:\Program Files\Docker\Docker\resources\bin\com.docker.backend.exe"
        );

        let published = rows
            .iter()
            .find(|row| row[column("local_port")] == "3333")
            .unwrap();
        assert_eq!(published[column("state")], "PUBLISHED");
        assert_eq!(published[column("source")], "docker");
        assert_eq!(published[column("pid")], "");
        assert_eq!(published[column("process_name")], "");
        assert_eq!(published[column("docker")], "yes");

        let web_rows: Vec<&Vec<String>> = rows
            .iter()
            .filter(|row| row[column("local_port")] == "8080")
            .collect();
        assert_eq!(web_rows.len(), 2);
        assert_eq!(web_rows[0][column("container_port")], "80");
        assert_eq!(web_rows[1][column("container_port")], "81");
        assert_eq!(web_rows[0][column("process_name")], "proxy, \"edge\"");
        assert_eq!(
            web_rows[0][column("executable_path")],
            r"C:\Tools\edge, proxy\edge.exe"
        );
    }

    #[test]
    fn csv_occupied_filtering_and_empty_results_keep_headers() {
        let scan = sample_scan();
        let udp = render_occupied_export(
            &scan,
            ExportFormat::Csv,
            DetailLevel::Minimal,
            ProtocolFilter::Udp,
            false,
        )
        .unwrap();
        let (_, rows) = parse_csv(&udp);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], "udp");
        assert_eq!(rows[0][1], "::1");
        assert_eq!(rows[0][2], "5353");

        let udp_detailed = render_occupied_export(
            &scan,
            ExportFormat::Csv,
            DetailLevel::Detailed,
            ProtocolFilter::Udp,
            false,
        )
        .unwrap();
        let (_, rows) = parse_csv(&udp_detailed);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], "2026-12-16T12:00:00+00:00");

        let all_states_off = render_occupied_export(
            &scan,
            ExportFormat::Csv,
            DetailLevel::Minimal,
            ProtocolFilter::Tcp,
            false,
        )
        .unwrap();
        let (_, rows) = parse_csv(&all_states_off);
        assert!(!rows.iter().any(|row| row[2] == "50000"));

        // Protocol filter with no matching free range still produces header-only CSV.
        let report = scanner::build_free_report(
            &scan,
            PortRange {
                start: 3333,
                end: 3333,
            },
            ProtocolFilter::Tcp,
        );
        let csv = render_free_export(
            &scan,
            &report,
            ExportFormat::Csv,
            DetailLevel::Minimal,
            ProtocolFilter::Tcp,
        )
        .unwrap();
        assert_eq!(csv, "protocol,range_start,range_end,port_count,status\n");
        let csv_detailed = render_free_export(
            &scan,
            &report,
            ExportFormat::Csv,
            DetailLevel::Detailed,
            ProtocolFilter::Tcp,
        )
        .unwrap();
        assert_eq!(
            csv_detailed,
            "generated_at,hostname,operating_system,docker_status,docker_context,scope,protocol_filter,requested_range,protocol,range_start,range_end,port_count,status,basis\n"
        );
    }

    #[test]
    fn markdown_occupied_minimal_and_detailed_are_structured() {
        let scan = sample_scan();
        let minimal = render_occupied_export(
            &scan,
            ExportFormat::Md,
            DetailLevel::Minimal,
            ProtocolFilter::Tcp,
            false,
        )
        .unwrap();
        assert!(minimal.starts_with("# Portscope Report - Occupied Ports\n"));
        assert!(minimal.contains("Protocol filter: TCP"));
        assert!(minimal.contains(
            "| Protocol | Local address | State | PID | Process | Docker | Container | Container port | Image |"
        ));
        assert!(minimal.contains(
            "| TCP | 127.0.0.1:5433 | LISTENING | 12480 | com.docker.backend.exe | yes | postgres18-dev | 5432 | postgres18-dev:1.0 |"
        ));
        assert!(
            minimal.contains(
                "| TCP | 0.0.0.0:5432 | LISTENING | 8768 | postgres.exe | no | - | - | - |"
            )
        );
        assert!(!minimal.contains("| 50000 |"));
        assert!(!minimal.contains('\x1b'));

        let detailed = render_occupied_export(
            &scan,
            ExportFormat::Md,
            DetailLevel::Detailed,
            ProtocolFilter::Both,
            true,
        )
        .unwrap();
        assert!(detailed.contains("- Generated at: 2026-12-16T12:00:00+00:00"));
        assert!(detailed.contains("- Hostname: TEST-PC"));
        assert!(detailed.contains("- Operating system: Windows 11 Test"));
        assert!(detailed.contains("- Scope: occupied"));
        assert!(
            detailed.contains("- Docker: Running (context 'kiri') - 4 published port mappings")
        );
        assert!(
            detailed
                .contains("- Basis: Windows socket table + Docker published ports (context kiri)")
        );
        assert!(detailed.contains("## Occupied Entries"));
        assert!(detailed.contains(
            "| Protocol | Family | Local address | Remote address | State | PID | Process | Executable path | Docker | Container | Container ID | Image | Host endpoint | Container port | Context | Source |"
        ));
        assert!(detailed.contains("| TCP | IPv4 | 127.0.0.1:5433 | - | LISTENING | 12480 |"));
        assert!(detailed.contains(
            "| TCP | IPv4 | 127.0.0.1:50000 | 203.0.113.5:443 | ESTABLISHED | 777 | browser.exe |"
        ));
        assert!(detailed.contains("| UDP | IPv6 | [::1]:5353 | - | BOUND | 900 | svchost.exe | - | no | - | - | - | - | - | - | windows |"));
        assert!(detailed.contains("| drawdb-app | drawdb-app-0123456789abcdef0123456789abcdef | drawdb-app:1.0 | 0.0.0.0:3333 | 80 | kiri | docker |"));
        assert!(detailed.contains("| no | - | - | - | - | - | - | windows |"));
    }

    #[test]
    fn txt_occupied_minimal_and_detailed_are_structured() {
        let scan = sample_scan();
        let minimal = render_occupied_export(
            &scan,
            ExportFormat::Txt,
            DetailLevel::Minimal,
            ProtocolFilter::Tcp,
            false,
        )
        .unwrap();
        assert!(minimal.starts_with("PORTSCOPE - OCCUPIED PORTS\n"));
        assert!(minimal.contains(
            "PROTO | LOCAL ADDRESS | STATE | PID | PROCESS | DOCKER | CONTAINER | CONTAINER PORT | IMAGE"
        ));
        assert!(minimal.contains(
            "TCP | 127.0.0.1:5433 | LISTENING | 12480 | com.docker.backend.exe | yes | postgres18-dev | 5432 | postgres18-dev:1.0"
        ));
        assert!(
            minimal
                .contains("TCP | 0.0.0.0:5432 | LISTENING | 8768 | postgres.exe | no | - | - | -")
        );
        assert!(!minimal.contains('\x1b'));

        let detailed = render_occupied_export(
            &scan,
            ExportFormat::Txt,
            DetailLevel::Detailed,
            ProtocolFilter::Both,
            true,
        )
        .unwrap();
        assert!(detailed.starts_with("PORTSCOPE REPORT - OCCUPIED PORTS (DETAILED)\n"));
        assert!(detailed.contains("Generated"));
        assert!(detailed.contains("Operating system"));
        assert!(detailed.contains("Entries"));
        assert!(detailed.contains("Docker mapping:"));
        assert!(detailed.contains("Docker mapping 1:"));
        assert!(detailed.contains("Docker mapping 2:"));
        assert!(detailed.contains("Context"));
        assert!(detailed.contains("Container ID"));
        assert!(detailed.contains("Ports"));
        assert!(detailed.contains("127.0.0.1:5433 -> 5432/tcp"));
        assert!(detailed.contains("0.0.0.0:8080 -> 80/tcp"));
        assert!(detailed.contains("0.0.0.0:8080 -> 81/tcp"));
        assert!(detailed.contains("[2] TCP 0.0.0.0:8080"));
        assert!(detailed.contains("Executable path"));
        assert!(detailed.contains("Remote"));
        assert!(detailed.contains("203.0.113.5:443"));
        assert!(detailed.contains("Source"));
        assert!(detailed.contains("PUBLISHED"));
        assert!(!detailed.contains('\x1b'));
    }

    #[test]
    fn markdown_free_minimal_and_detailed_cover_both_protocols() {
        let scan = sample_scan();
        let report = scanner::build_free_report(
            &scan,
            PortRange {
                start: 3330,
                end: 3340,
            },
            ProtocolFilter::Both,
        );

        let minimal = render_free_export(
            &scan,
            &report,
            ExportFormat::Md,
            DetailLevel::Minimal,
            ProtocolFilter::Both,
        )
        .unwrap();
        assert!(minimal.starts_with("# Portscope Report - Available Ports\n"));
        assert!(minimal.contains("Requested range: 3330-3340 | Protocol filter: TCP + UDP"));
        assert!(minimal.contains("**Availability:**"));
        assert!(minimal.contains("not a guarantee that a port can be bound"));
        assert!(minimal.contains("## TCP - Not Currently Bound"));
        assert!(minimal.contains("## UDP - Not Currently Bound"));
        assert!(minimal.contains("| Range | Start port | End port | Port count |"));
        assert!(minimal.contains("| 3330-3332 | 3330 | 3332 | 3 |"));
        assert!(minimal.contains("| 3334-3340 | 3334 | 3340 | 7 |"));
        assert!(!minimal.contains("| 3333 | 3333 | 3333 | 1 |"));
        assert!(!minimal.contains("- Hostname:"));

        let detailed = render_free_export(
            &scan,
            &report,
            ExportFormat::Md,
            DetailLevel::Detailed,
            ProtocolFilter::Both,
        )
        .unwrap();
        assert!(detailed.contains("- Generated at: 2026-12-16T12:00:00+00:00"));
        assert!(detailed.contains("- Hostname: TEST-PC"));
        assert!(detailed.contains("- Scope: free"));
        assert!(detailed.contains("- Requested range: 3330-3340"));
        assert!(detailed.contains("- Free ports: 10 of 11"));
        assert!(detailed.contains("- Ranges: 2"));
        assert!(detailed.contains("- Free ports: 11 of 11"));
        assert!(detailed.contains("- Ranges: 1"));

        let single_port = scanner::build_free_report(
            &scan,
            PortRange {
                start: 3341,
                end: 3343,
            },
            ProtocolFilter::Tcp,
        );
        let single_md = render_free_export(
            &scan,
            &single_port,
            ExportFormat::Md,
            DetailLevel::Minimal,
            ProtocolFilter::Tcp,
        )
        .unwrap();
        assert!(single_md.contains("| 3341-3343 | 3341 | 3343 | 3 |"));

        let exact_port = scanner::build_free_report(
            &scan,
            PortRange {
                start: 3341,
                end: 3341,
            },
            ProtocolFilter::Tcp,
        );
        let exact_md = render_free_export(
            &scan,
            &exact_port,
            ExportFormat::Md,
            DetailLevel::Minimal,
            ProtocolFilter::Tcp,
        )
        .unwrap();
        assert!(exact_md.contains("| 3341 | 3341 | 3341 | 1 |"));
    }

    #[test]
    fn txt_free_minimal_and_detailed_are_structured() {
        let scan = sample_scan();
        let report = scanner::build_free_report(
            &scan,
            PortRange {
                start: 3330,
                end: 3340,
            },
            ProtocolFilter::Both,
        );

        let minimal = render_free_export(
            &scan,
            &report,
            ExportFormat::Txt,
            DetailLevel::Minimal,
            ProtocolFilter::Both,
        )
        .unwrap();
        assert!(minimal.starts_with("PORTSCOPE - AVAILABLE PORTS\n"));
        assert!(minimal.contains("PROTO | RANGE | PORT COUNT"));
        assert!(minimal.contains("TCP | 3330-3332 | 3"));
        assert!(minimal.contains("TCP | 3334-3340 | 7"));
        assert!(minimal.contains("UDP | 3330-3340 | 11"));
        assert!(!minimal.contains("TCP | 3333"));
        assert!(
            minimal
                .contains("Note: \"free\" means not currently bound or published in this snapshot")
        );
        assert!(minimal.contains("not a guarantee that a port can be bound"));

        let detailed = render_free_export(
            &scan,
            &report,
            ExportFormat::Txt,
            DetailLevel::Detailed,
            ProtocolFilter::Both,
        )
        .unwrap();
        assert!(detailed.starts_with("PORTSCOPE REPORT - AVAILABLE PORTS (DETAILED)\n"));
        assert!(detailed.contains("Generated"));
        assert!(detailed.contains("Basis"));
        assert!(detailed.contains("TCP - NOT CURRENTLY BOUND"));
        assert!(detailed.contains("UDP - NOT CURRENTLY BOUND"));
        assert!(detailed.contains("Free ports"));
        assert!(detailed.contains("10 of 11"));
        assert!(detailed.contains("  3330-3332\n"));
        assert!(detailed.contains("  3334-3340\n"));
        assert!(detailed.contains("  3330-3340\n"));
    }

    #[test]
    fn csv_free_detailed_has_metadata_and_bindability_wording() {
        let scan = sample_scan();
        let report = scanner::build_free_report(
            &scan,
            PortRange {
                start: 3330,
                end: 3340,
            },
            ProtocolFilter::Tcp,
        );
        let csv = render_free_export(
            &scan,
            &report,
            ExportFormat::Csv,
            DetailLevel::Detailed,
            ProtocolFilter::Tcp,
        )
        .unwrap();
        let (headers, rows) = parse_csv(&csv);
        assert_eq!(headers, FREE_CSV_DETAILED_HEADERS.to_vec());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][0], "2026-12-16T12:00:00+00:00");
        assert_eq!(rows[0][1], "TEST-PC");
        assert_eq!(rows[0][2], "Windows 11 Test");
        assert_eq!(rows[0][3], "running");
        assert_eq!(rows[0][4], "kiri");
        assert_eq!(rows[0][5], "free");
        assert_eq!(rows[0][6], "tcp");
        assert_eq!(rows[0][7], "3330-3340");
        assert_eq!(rows[0][8], "tcp");
        assert_eq!(rows[0][9], "3330");
        assert_eq!(rows[0][10], "3332");
        assert_eq!(rows[0][11], "3");
        assert_eq!(rows[0][12], "not_currently_bound");
        assert_eq!(
            rows[0][13],
            "Windows socket table + Docker published ports (context kiri); not a bindability guarantee"
        );

        let minimal = render_free_export(
            &scan,
            &report,
            ExportFormat::Csv,
            DetailLevel::Minimal,
            ProtocolFilter::Tcp,
        )
        .unwrap();
        let (headers, rows) = parse_csv(&minimal);
        assert_eq!(headers, FREE_CSV_MINIMAL_HEADERS.to_vec());
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0],
            vec!["tcp", "3330", "3332", "3", "not_currently_bound"]
        );
        assert_eq!(
            rows[1],
            vec!["tcp", "3334", "3340", "7", "not_currently_bound"]
        );
    }

    #[test]
    fn docker_unavailable_exports_reflect_metadata_without_failing() {
        let mut scan = sample_scan();
        scan.docker = DockerSnapshot::unavailable(
            Some("kiri".to_string()),
            "Docker is unavailable (context 'kiri'): daemon not running.",
        );
        for entry in &mut scan.entries {
            entry.docker_mappings.clear();
        }
        scan.entries.retain(|entry| !entry.is_docker_only());

        let csv = render_occupied_export(
            &scan,
            ExportFormat::Csv,
            DetailLevel::Detailed,
            ProtocolFilter::Both,
            true,
        )
        .unwrap();
        let (headers, rows) = parse_csv(&csv);
        let column = |name: &str| headers.iter().position(|header| header == name).unwrap();
        assert!(!rows.is_empty());
        assert!(
            rows.iter()
                .all(|row| row[column("docker_status")] == "unavailable")
        );
        assert!(
            rows.iter()
                .all(|row| row[column("docker_context")] == "kiri")
        );
        assert!(rows.iter().all(|row| row[column("docker")] == "no"));
        assert!(
            rows.iter()
                .all(|row| row[column("container_name")].is_empty())
        );

        let report = scanner::build_free_report(
            &scan,
            PortRange {
                start: 3000,
                end: 3002,
            },
            ProtocolFilter::Tcp,
        );
        let free_csv = render_free_export(
            &scan,
            &report,
            ExportFormat::Csv,
            DetailLevel::Detailed,
            ProtocolFilter::Tcp,
        )
        .unwrap();
        let (headers, rows) = parse_csv(&free_csv);
        let basis_index = headers.iter().position(|header| header == "basis").unwrap();
        let status_index = headers
            .iter()
            .position(|header| header == "docker_status")
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][status_index], "unavailable");
        assert!(rows[0][basis_index].contains("Windows socket table only (Docker unavailable)"));
        assert!(rows[0][basis_index].ends_with("; not a bindability guarantee"));
    }

    #[test]
    fn markdown_and_txt_cells_collapse_newlines_and_escape_pipes() {
        assert_eq!(clean_text("  a\n\tb\r\nc  "), "a b c");
        assert_eq!(plain_cell(""), "-");
        assert_eq!(markdown_cell("edge|proxy\nrest"), "edge\\|proxy rest");
        assert_eq!(plain_cell("plain value"), "plain value");
    }

    #[test]
    fn empty_occupied_reports_keep_structure() {
        let mut scan = sample_scan();
        scan.entries.clear();
        let scan_docker_cleared = ScanResult {
            docker: DockerSnapshot::running(Some("kiri".to_string()), Vec::new()),
            ..scan
        };
        let md = render_occupied_export(
            &scan_docker_cleared,
            ExportFormat::Md,
            DetailLevel::Minimal,
            ProtocolFilter::Both,
            false,
        )
        .unwrap();
        assert!(md.contains("| Protocol | Local address |"));
        assert!(md.contains("_No matching occupied ports._"));

        let txt = render_occupied_export(
            &scan_docker_cleared,
            ExportFormat::Txt,
            DetailLevel::Minimal,
            ProtocolFilter::Both,
            false,
        )
        .unwrap();
        assert!(txt.contains("PROTO | LOCAL ADDRESS | STATE | PID | PROCESS | DOCKER"));

        let detailed_txt = render_occupied_export(
            &scan_docker_cleared,
            ExportFormat::Txt,
            DetailLevel::Detailed,
            ProtocolFilter::Both,
            true,
        )
        .unwrap();
        assert!(detailed_txt.contains("(no matching occupied ports)"));

        let detailed_md = render_occupied_export(
            &scan_docker_cleared,
            ExportFormat::Md,
            DetailLevel::Detailed,
            ProtocolFilter::Both,
            true,
        )
        .unwrap();
        assert!(detailed_md.contains("_No matching occupied ports._"));
    }
}
