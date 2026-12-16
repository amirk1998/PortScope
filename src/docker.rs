use std::collections::HashMap;
use std::env;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::model::{
    DockerContainer, DockerMapping, DockerNetworkEndpoint, DockerSnapshot, Protocol,
};

const DOCKER_RUN_TIMEOUT: Duration = Duration::from_secs(4);
const DOCKER_CONTEXT_TIMEOUT: Duration = Duration::from_secs(2);
const INSPECT_CHUNK_SIZE: usize = 40;

const INSPECT_FORMAT: &str =
    "{{.Id}}\t{{.State.Status}}\t{{json .Config.Labels}}\t{{json .NetworkSettings.Networks}}";

#[derive(Debug, Deserialize)]
struct DockerPsRow {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "Image", default)]
    image: String,
    #[serde(rename = "Names", default)]
    names: String,
    #[serde(rename = "Ports", default)]
    ports: String,
    #[serde(rename = "Labels", default)]
    labels: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "Networks", default)]
    networks: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedDockerPs {
    pub mappings: Vec<DockerMapping>,
    pub containers: Vec<DockerContainer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComposeMetadata {
    pub project: Option<String>,
    pub service: Option<String>,
    pub working_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedContainer {
    pub id: String,
    pub status: Option<String>,
    pub compose: ComposeMetadata,
    pub networks: Vec<DockerNetworkEndpoint>,
}

enum CommandError {
    Timeout,
    NotFound,
    Io(String),
}

struct CommandOutput {
    success: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Queries Docker for the active (or explicitly requested) context and running
/// containers. This function never fails the application: every Docker problem
/// is returned as an unavailable snapshot with a concise user-facing warning.
/// An explicit context only adds `--context NAME` to Docker CLI invocations; it
/// never changes the user's globally selected Docker context.
pub fn collect_docker_snapshot(context_override: Option<&str>) -> DockerSnapshot {
    let Some(program) = find_docker_program() else {
        return DockerSnapshot::unavailable(
            None,
            "Docker CLI was not found; continuing with Windows socket inspection only.",
        );
    };

    let context = match context_override {
        Some(context) => Some(context.to_string()),
        None => active_context(&program),
    };
    let context_note = context
        .as_deref()
        .map(|name| format!(" (context '{name}')"))
        .unwrap_or_default();

    let mut args: Vec<&str> = Vec::new();
    if let Some(context) = context_override {
        args.push("--context");
        args.push(context);
    }
    args.extend([
        "ps",
        "--no-trunc",
        "--format",
        "{{json .}}",
        "--filter",
        "status=running",
    ]);

    let output = match run_command(&program, &args, DOCKER_RUN_TIMEOUT) {
        Ok(output) => output,
        Err(CommandError::Timeout) => {
            return DockerSnapshot::unavailable(
                context,
                format!(
                    "Docker command timed out after {}s{context_note}; continuing with Windows socket inspection only.",
                    DOCKER_RUN_TIMEOUT.as_secs()
                ),
            );
        }
        Err(CommandError::NotFound) => {
            return DockerSnapshot::unavailable(
                context,
                "Docker CLI was not found; continuing with Windows socket inspection only.",
            );
        }
        Err(CommandError::Io(message)) => {
            return DockerSnapshot::unavailable(
                context,
                format!(
                    "Docker could not be started{context_note}: {message}. Continuing with Windows socket inspection only."
                ),
            );
        }
    };

    if !output.success {
        let detail = summarize_docker_error(&output.stderr, output.code);
        return DockerSnapshot::unavailable(
            context,
            format!(
                "Docker is unavailable{context_note}: {detail} Continuing with Windows socket inspection only."
            ),
        );
    }

    let mut parsed = match parse_docker_ps_rows(&output.stdout, context.as_deref()) {
        Ok(parsed) => parsed,
        Err(error) => {
            return DockerSnapshot::unavailable(
                context,
                format!(
                    "Docker is unavailable{context_note}: could not parse container output ({error}). Continuing with Windows socket inspection only."
                ),
            );
        }
    };

    let ids: Vec<String> = parsed
        .containers
        .iter()
        .map(|container| container.id.clone())
        .filter(|id| !id.is_empty())
        .collect();

    let (inspected, inspect_succeeded, inspect_warning) = if ids.is_empty() {
        (Vec::new(), true, None)
    } else {
        match inspect_containers(&program, context_override, &ids) {
            Ok(inspected) => (inspected, true, None),
            Err(error) => (
                Vec::new(),
                false,
                Some(format!(
                    "Docker container metadata inspection failed{context_note}: {error} Container IP addresses and inspected metadata are unavailable; published port mappings from 'docker ps' are still shown."
                )),
            ),
        }
    };

    merge_inspect_metadata(&mut parsed, &inspected);

    DockerSnapshot::running_with_metadata(
        context,
        parsed.mappings,
        parsed.containers,
        true,
        inspect_succeeded,
        inspect_warning,
    )
}

fn find_docker_program() -> Option<PathBuf> {
    find_docker_program_in(
        env::var_os("PATH").as_deref(),
        env::var_os("ProgramFiles").as_deref(),
    )
}

fn find_docker_program_in(
    path_value: Option<&std::ffi::OsStr>,
    program_files: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if let Some(path_value) = path_value {
        for directory in env::split_paths(path_value) {
            if directory.as_os_str().is_empty() {
                continue;
            }
            let candidate = directory.join("docker.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if let Some(program_files) = program_files {
        let candidate = PathBuf::from(program_files)
            .join("Docker")
            .join("Docker")
            .join("resources")
            .join("bin")
            .join("docker.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    None
}

fn active_context(program: &Path) -> Option<String> {
    match run_command(program, &["context", "show"], DOCKER_CONTEXT_TIMEOUT) {
        Ok(output) if output.success => {
            let name = output.stdout.trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
            env_context()
        }
        _ => env_context(),
    }
}

fn env_context() -> Option<String> {
    env::var("DOCKER_CONTEXT")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn run_command(
    program: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<CommandOutput, CommandError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                CommandError::NotFound
            } else {
                CommandError::Io(error.to_string())
            }
        })?;

    let (Some(stdout_pipe), Some(stderr_pipe)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CommandError::Io(
            "failed to capture Docker output pipes".to_string(),
        ));
    };

    let stdout_thread = thread::spawn(move || read_all(stdout_pipe));
    let stderr_thread = thread::spawn(move || read_all(stderr_pipe));
    let started = Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_thread.join().unwrap_or_default();
                let stderr = stderr_thread.join().unwrap_or_default();
                return Ok(CommandOutput {
                    success: status.success(),
                    code: status.code(),
                    stdout: String::from_utf8_lossy(&stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr).into_owned(),
                });
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(CommandError::Timeout);
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(CommandError::Io(error.to_string()));
            }
        }
    }
}

fn read_all(mut reader: impl Read) -> Vec<u8> {
    let mut buffer = Vec::new();
    let _ = reader.read_to_end(&mut buffer);
    buffer
}

fn summarize_docker_error(stderr: &str, code: Option<i32>) -> String {
    let first_line = stderr
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| {
            let collapsed: String = line.split_whitespace().collect::<Vec<_>>().join(" ");
            let truncated = collapsed.chars().count() > 240;
            let mut text: String = collapsed.chars().take(240).collect();
            if truncated {
                text.push_str("...");
            } else if !text.ends_with(['.', '!', '?']) {
                text.push('.');
            }
            text
        });
    first_line.unwrap_or_else(|| {
        format!(
            "docker exited with code {}.",
            code.map_or_else(|| "unknown".to_string(), |value| value.to_string())
        )
    })
}

fn inspect_containers(
    program: &Path,
    context_override: Option<&str>,
    ids: &[String],
) -> Result<Vec<InspectedContainer>, String> {
    let mut inspected = Vec::new();
    for chunk in ids.chunks(INSPECT_CHUNK_SIZE) {
        let mut args: Vec<&str> = Vec::new();
        if let Some(context) = context_override {
            args.push("--context");
            args.push(context);
        }
        args.extend(["inspect", "--type", "container", "--format", INSPECT_FORMAT]);
        args.extend(chunk.iter().map(String::as_str));

        let output = match run_command(program, &args, DOCKER_RUN_TIMEOUT) {
            Ok(output) => output,
            Err(CommandError::Timeout) => {
                return Err(format!(
                    "docker inspect timed out after {}s",
                    DOCKER_RUN_TIMEOUT.as_secs()
                ));
            }
            Err(CommandError::NotFound) => return Err("Docker CLI was not found".to_string()),
            Err(CommandError::Io(message)) => {
                return Err(format!("docker inspect could not be started: {message}"));
            }
        };
        if !output.success {
            return Err(summarize_docker_error(&output.stderr, output.code));
        }
        let mut chunk_metadata = parse_inspect_output(&output.stdout)?;
        inspected.append(&mut chunk_metadata);
    }
    Ok(inspected)
}

/// Parses batched `docker inspect --format "{{.Id}}\t...\t{{json .Config.Labels}}\t{{json .NetworkSettings.Networks}}"`.
pub fn parse_inspect_output(output: &str) -> Result<Vec<InspectedContainer>, String> {
    let mut inspected = Vec::new();
    for (index, raw_line) in output.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(4, '\t');
        let (Some(id), Some(status), Some(labels_json), Some(networks_json)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!(
                "unexpected inspect output on line {}: expected 4 tab-separated fields",
                index + 1
            ));
        };
        let id = id.trim().to_string();
        if id.is_empty() {
            return Err(format!(
                "missing container id on inspect line {}",
                index + 1
            ));
        }
        let labels_value: serde_json::Value =
            serde_json::from_str(labels_json.trim()).map_err(|error| {
                format!("invalid labels JSON on inspect line {}: {error}", index + 1)
            })?;
        let labels = labels_from_inspect_value(&labels_value);
        let networks_value: serde_json::Value = serde_json::from_str(networks_json.trim())
            .map_err(|error| {
                format!(
                    "invalid network JSON on inspect line {}: {error}",
                    index + 1
                )
            })?;
        let networks = parse_inspect_networks(&networks_value)?;
        let compose = compose_from_label_map(&labels);
        let status = status.trim();
        inspected.push(InspectedContainer {
            id,
            status: (!status.is_empty()).then(|| status.to_string()),
            compose,
            networks,
        });
    }
    Ok(inspected)
}

fn labels_from_inspect_value(value: &serde_json::Value) -> HashMap<String, String> {
    let mut labels = HashMap::new();
    if let Some(map) = value.as_object() {
        for (key, raw) in map {
            if let Some(text) = raw.as_str() {
                labels.insert(key.clone(), text.to_string());
            }
        }
    }
    labels
}

fn parse_inspect_networks(value: &serde_json::Value) -> Result<Vec<DockerNetworkEndpoint>, String> {
    let Some(map) = value.as_object() else {
        return Ok(Vec::new());
    };
    let mut networks = Vec::new();
    for (network, details) in map {
        let Some(object) = details.as_object() else {
            continue;
        };
        let ipv4 = object
            .get("IPAddress")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();
        let ipv6 = object
            .get("GlobalIPv6Address")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();
        let ip_address = if !ipv4.is_empty() {
            ipv4.parse::<IpAddr>().ok()
        } else if !ipv6.is_empty() {
            ipv6.parse::<IpAddr>().ok()
        } else {
            None
        };
        networks.push(DockerNetworkEndpoint {
            network: network.clone(),
            ip_address,
        });
    }
    networks.sort_by(|left, right| left.network.cmp(&right.network));
    Ok(networks)
}

pub fn compose_from_label_map(labels: &HashMap<String, String>) -> ComposeMetadata {
    let get = |key: &str| {
        labels
            .get(key)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    ComposeMetadata {
        project: get("com.docker.compose.project"),
        service: get("com.docker.compose.service"),
        working_dir: get("com.docker.compose.project.working_dir"),
    }
}

/// Parses the comma-separated `Labels` column emitted by `docker ps --format {{json .}}`.
pub fn parse_compose_labels(labels: &str) -> ComposeMetadata {
    let mut map = HashMap::new();
    for pair in labels.split(',') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.starts_with("com.docker.compose.") {
            map.insert(key.to_string(), value.trim().to_string());
        }
    }
    compose_from_label_map(&map)
}

fn merge_inspect_metadata(parsed: &mut ParsedDockerPs, inspected: &[InspectedContainer]) {
    let by_id: HashMap<&str, &InspectedContainer> = inspected
        .iter()
        .map(|container| (container.id.as_str(), container))
        .collect();
    let mut updated_containers: Vec<DockerContainer> = parsed
        .containers
        .iter()
        .map(|container| {
            let mut updated = container.clone();
            if let Some(metadata) = by_id.get(container.id.as_str()) {
                if updated.status.is_none() {
                    if let Some(status) = &metadata.status {
                        updated.status = Some(status.clone());
                    }
                }
                if metadata.compose.project.is_some() {
                    updated.compose_project = metadata.compose.project.clone();
                }
                if metadata.compose.service.is_some() {
                    updated.compose_service = metadata.compose.service.clone();
                }
                if metadata.compose.working_dir.is_some() {
                    updated.compose_working_dir = metadata.compose.working_dir.clone();
                }
                if !metadata.networks.is_empty() {
                    updated.networks = metadata.networks.clone();
                }
            }
            updated
        })
        .collect();
    for metadata in inspected {
        if !updated_containers
            .iter()
            .any(|container| container.id == metadata.id)
        {
            updated_containers.push(DockerContainer {
                id: metadata.id.clone(),
                name: metadata.id.chars().take(12).collect::<String>(),
                image: String::new(),
                status: metadata.status.clone(),
                compose_project: metadata.compose.project.clone(),
                compose_service: metadata.compose.service.clone(),
                compose_working_dir: metadata.compose.working_dir.clone(),
                networks: metadata.networks.clone(),
            });
        }
    }
    parsed.containers = updated_containers;

    for mapping in &mut parsed.mappings {
        if let Some(metadata) = by_id.get(mapping.container_id.as_str()) {
            if mapping.container_status.is_none() {
                if let Some(status) = &metadata.status {
                    mapping.container_status = Some(status.clone());
                }
            }
            if let Some(ip) = metadata
                .networks
                .iter()
                .find_map(|network| network.ip_address)
            {
                mapping.container_ip = Some(ip);
            }
            if metadata.compose.project.is_some() {
                mapping.compose_project = metadata.compose.project.clone();
            }
            if metadata.compose.service.is_some() {
                mapping.compose_service = metadata.compose.service.clone();
            }
            if metadata.compose.working_dir.is_some() {
                mapping.compose_working_dir = metadata.compose.working_dir.clone();
            }
        }
    }
}

pub fn parse_docker_ps_output(
    output: &str,
    context: Option<&str>,
) -> Result<Vec<DockerMapping>, String> {
    parse_docker_ps_rows(output, context).map(|parsed| parsed.mappings)
}

pub fn parse_docker_ps_rows(output: &str, context: Option<&str>) -> Result<ParsedDockerPs, String> {
    let mut parsed = ParsedDockerPs::default();
    for (index, line) in output.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let row: DockerPsRow = serde_json::from_str(line)
            .map_err(|error| format!("invalid JSON on line {}: {error}", index + 1))?;
        if row.id.is_empty() && row.image.is_empty() && row.names.is_empty() && row.ports.is_empty()
        {
            continue;
        }
        let container_name = container_name_from_row(&row);
        let compose = parse_compose_labels(&row.labels);
        let status = row.status.trim();
        let container_status = (!status.is_empty()).then(|| status.to_string());
        let networks: Vec<DockerNetworkEndpoint> = row
            .networks
            .split(',')
            .map(str::trim)
            .filter(|network| !network.is_empty())
            .map(|network| DockerNetworkEndpoint {
                network: network.to_string(),
                ip_address: None,
            })
            .collect();

        if !row.id.is_empty()
            && !parsed
                .containers
                .iter()
                .any(|container| container.id == row.id)
        {
            parsed.containers.push(DockerContainer {
                id: row.id.clone(),
                name: container_name.clone(),
                image: row.image.clone(),
                status: container_status.clone(),
                compose_project: compose.project.clone(),
                compose_service: compose.service.clone(),
                compose_working_dir: compose.working_dir.clone(),
                networks,
            });
        }

        for mapping in parse_ports_field_with_meta(
            &row.ports,
            &container_name,
            &row.id,
            &row.image,
            context,
            container_status.as_deref(),
            &compose,
        ) {
            if !parsed.mappings.contains(&mapping) {
                parsed.mappings.push(mapping);
            }
        }
    }
    Ok(parsed)
}

fn container_name_from_row(row: &DockerPsRow) -> String {
    row.names
        .split(',')
        .map(str::trim)
        .find(|name| !name.is_empty())
        .map(|name| name.trim_start_matches('/').to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| {
            let fallback: String = row.id.chars().take(12).collect();
            if fallback.is_empty() {
                "unknown-container".to_string()
            } else {
                fallback
            }
        })
}

pub fn parse_ports_field(
    ports: &str,
    container_name: &str,
    container_id: &str,
    image: &str,
    context: Option<&str>,
) -> Vec<DockerMapping> {
    parse_ports_field_with_meta(
        ports,
        container_name,
        container_id,
        image,
        context,
        None,
        &ComposeMetadata::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_ports_field_with_meta(
    ports: &str,
    container_name: &str,
    container_id: &str,
    image: &str,
    context: Option<&str>,
    container_status: Option<&str>,
    compose: &ComposeMetadata,
) -> Vec<DockerMapping> {
    let mut mappings = Vec::new();
    for segment in ports.split(',') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let Some((host_part, container_part)) = segment.split_once("->") else {
            continue; // Exposed-only port, not published to the host.
        };
        let Some((container_port_text, protocol_text)) = container_part.trim().split_once('/')
        else {
            continue;
        };
        let Some(protocol) = parse_protocol(protocol_text) else {
            continue;
        };
        let Some((container_start, container_end)) = parse_port_spec(container_port_text) else {
            continue;
        };
        let Some((host_ip, host_start, host_end)) = parse_host_spec(host_part) else {
            continue;
        };

        for (host_port, container_port) in
            expand_port_pairs(host_start, host_end, container_start, container_end)
        {
            let mapping = DockerMapping {
                context: context.map(str::to_string),
                container_name: container_name.to_string(),
                container_id: container_id.to_string(),
                image: image.to_string(),
                container_status: container_status.map(str::to_string),
                container_ip: None,
                compose_project: compose.project.clone(),
                compose_service: compose.service.clone(),
                compose_working_dir: compose.working_dir.clone(),
                host_ip,
                host_port,
                container_port,
                protocol,
            };
            if !mappings.contains(&mapping) {
                mappings.push(mapping);
            }
        }
    }
    mappings
}

fn parse_protocol(text: &str) -> Option<Protocol> {
    match text.trim().to_ascii_lowercase().as_str() {
        "tcp" => Some(Protocol::Tcp),
        "udp" => Some(Protocol::Udp),
        _ => None,
    }
}

fn parse_port_spec(text: &str) -> Option<(u16, u16)> {
    let text = text.trim();
    if let Some((start_text, end_text)) = text.split_once('-') {
        let start = parse_port_value(start_text)?;
        let end = parse_port_value(end_text)?;
        (start <= end).then_some((start, end))
    } else {
        let port = parse_port_value(text)?;
        Some((port, port))
    }
}

fn parse_port_value(text: &str) -> Option<u16> {
    let value: u32 = text.trim().parse().ok()?;
    (1..=65535).contains(&value).then_some(value as u16)
}

fn parse_host_spec(text: &str) -> Option<(IpAddr, u16, u16)> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }

    if let Some(rest) = text.strip_prefix('[') {
        let (ip_text, ports_text) = rest.split_once("]:")?;
        let ip_text = ip_text.split('%').next().unwrap_or(ip_text);
        let ip: IpAddr = ip_text.trim().parse().ok()?;
        if !ip.is_ipv6() {
            return None;
        }
        let (start, end) = parse_port_spec(ports_text)?;
        return Some((ip, start, end));
    }

    if let Some((ip_text, ports_text)) = text.rsplit_once(':') {
        let ip_text = ip_text.split('%').next().unwrap_or(ip_text);
        let Ok(ip) = ip_text.trim().parse::<IpAddr>() else {
            return None;
        };
        let (start, end) = parse_port_spec(ports_text)?;
        return Some((ip, start, end));
    }

    let (start, end) = parse_port_spec(text)?;
    Some((IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), start, end))
}

fn expand_port_pairs(
    host_start: u16,
    host_end: u16,
    container_start: u16,
    container_end: u16,
) -> Vec<(u16, u16)> {
    let host_count = host_end as u32 - host_start as u32 + 1;
    let container_count = container_end as u32 - container_start as u32 + 1;
    if host_count == container_count {
        return (0..host_count)
            .map(|offset| {
                (
                    (host_start as u32 + offset) as u16,
                    (container_start as u32 + offset) as u16,
                )
            })
            .collect();
    }
    if container_count == 1 {
        return (host_start..=host_end)
            .map(|host_port| (host_port, container_start))
            .collect();
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_single_ipv4_mapping() {
        let mappings = parse_ports_field(
            "127.0.0.1:5433->5432/tcp",
            "postgres18-dev",
            "3f9e254a3cf731525c3a313586c38ed6812d05dfb6082e8585ae7d63045e57fe",
            "postgres:18.7",
            Some("kiri"),
        );
        assert_eq!(mappings.len(), 1);
        let mapping = &mappings[0];
        assert_eq!(mapping.host_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(mapping.host_port, 5433);
        assert_eq!(mapping.container_port, 5432);
        assert_eq!(mapping.protocol, Protocol::Tcp);
        assert_eq!(mapping.container_name, "postgres18-dev");
        assert_eq!(mapping.image, "postgres:18.7");
        assert_eq!(mapping.context.as_deref(), Some("kiri"));
        assert_eq!(mapping.container_status, None);
        assert_eq!(mapping.compose_project, None);
    }

    #[test]
    fn parses_ipv4_and_ipv6_wildcard_mappings() {
        let mappings = parse_ports_field(
            "0.0.0.0:3333->80/tcp, [::]:3333->80/tcp",
            "drawdb-app",
            "abc123",
            "drawdb",
            None,
        );
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0].host_ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(mappings[1].host_ip, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(mappings[1].host_port, 3333);
        assert_eq!(mappings[1].container_port, 80);
    }

    #[test]
    fn parses_udp_ipv6_loopback_and_legacy_colon_form() {
        let mappings = parse_ports_field(
            "[::1]:5353->53/udp, :::8080->80/tcp",
            "dns",
            "id",
            "image:1",
            None,
        );
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0].protocol, Protocol::Udp);
        assert_eq!(mappings[0].host_ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(mappings[1].host_ip, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(mappings[1].host_port, 8080);
    }

    #[test]
    fn expands_matching_port_ranges() {
        let mappings = parse_ports_field(
            "0.0.0.0:8000-8002->9000-9002/tcp",
            "range-app",
            "id",
            "image",
            None,
        );
        assert_eq!(mappings.len(), 3);
        let pairs: Vec<(u16, u16)> = mappings
            .iter()
            .map(|m| (m.host_port, m.container_port))
            .collect();
        assert_eq!(pairs, vec![(8000, 9000), (8001, 9001), (8002, 9002)]);
    }

    #[test]
    fn maps_host_range_to_single_container_port() {
        let mappings = parse_ports_field("0.0.0.0:8000-8001->80/tcp", "app", "id", "img", None);
        let pairs: Vec<(u16, u16)> = mappings
            .iter()
            .map(|m| (m.host_port, m.container_port))
            .collect();
        assert_eq!(pairs, vec![(8000, 80), (8001, 80)]);
    }

    #[test]
    fn ignores_unpublished_and_malformed_segments() {
        let mappings = parse_ports_field(
            "80/tcp, 443/tcp, bogus, 1.2.3.4:abc->80/tcp, 127.0.0.1:8080->80/sctp, 127.0.0.1:9090->90/tcp",
            "app",
            "id",
            "img",
            None,
        );
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].host_port, 9090);
        assert_eq!(mappings[0].container_port, 90);
    }

    #[test]
    fn parses_json_lines_and_keeps_multiple_containers() {
        let output = concat!(
            r#"{"ID":"aaaa1111bbbb2222","Image":"postgres:18.7","Names":"postgres18-dev","Ports":"127.0.0.1:5433->5432/tcp"}"#,
            "\n",
            r#"{"ID":"cccc3333dddd4444","Image":"nginx:latest","Names":"web,web-alias","Ports":"0.0.0.0:8080->80/tcp, [::]:8080->80/tcp"}"#,
            "\n",
            r#"{"ID":"eeee5555ffff6666","Image":"builder","Names":"","Ports":""}"#
        );
        let mappings = parse_docker_ps_output(output, Some("desktop-linux")).unwrap();
        assert_eq!(mappings.len(), 3);
        assert_eq!(mappings[0].container_name, "postgres18-dev");
        assert_eq!(mappings[1].container_name, "web");
        assert_eq!(mappings[1].context.as_deref(), Some("desktop-linux"));
        assert_eq!(mappings[2].container_name, "web");
    }

    #[test]
    fn parses_compose_labels_and_keeps_containers_without_published_ports() {
        let output = concat!(
            r#"{"ID":"cccc3333dddd4444","Image":"nginx:latest","Names":"web","Ports":"0.0.0.0:8080->80/tcp","Labels":"com.docker.compose.project=shop,com.docker.compose.service=frontend,com.docker.compose.project.working_dir=C:\\src\\shop,org.opencontainers.image.title=web","Status":"Up 5 minutes"}"#,
            "\n",
            r#"{"ID":"eeee5555ffff6666","Image":"redis:7","Names":"cache","Ports":"","Labels":"","Status":"Up 2 minutes"}"#,
            "\n",
            r#"{"ID":"ffff777788889999","Image":"worker:1","Names":"worker","Ports":"6379/tcp","Status":"Up 1 minute"}"#
        );
        let parsed = parse_docker_ps_rows(output, Some("desktop-linux")).unwrap();
        assert_eq!(parsed.mappings.len(), 1);
        let mapping = &parsed.mappings[0];
        assert_eq!(mapping.container_status.as_deref(), Some("Up 5 minutes"));
        assert_eq!(mapping.compose_project.as_deref(), Some("shop"));
        assert_eq!(mapping.compose_service.as_deref(), Some("frontend"));
        assert_eq!(mapping.compose_working_dir.as_deref(), Some(r"C:\src\shop"));
        assert_eq!(parsed.containers.len(), 3);
        assert_eq!(parsed.containers[1].name, "cache");
        assert!(parsed.containers[1].networks.is_empty());
        assert_eq!(parsed.containers[2].status.as_deref(), Some("Up 1 minute"));
        assert_eq!(parsed.containers[2].compose_service, None);
    }

    #[test]
    fn parses_batched_inspect_output_with_networks_and_labels() {
        let output = concat!(
            "cccc3333dddd4444\trunning\t{\"com.docker.compose.project\":\"shop\",\"com.docker.compose.service\":\"frontend\"}\t{\"shop_default\":{\"IPAddress\":\"172.18.0.4\",\"GlobalIPv6Address\":\"\"},\"other\":{\"IPAddress\":\"\",\"GlobalIPv6Address\":\"fd00::4\"}}",
            "\n",
            "eeee5555ffff6666\trunning\tnull\t{}\n"
        );
        let inspected = parse_inspect_output(output).unwrap();
        assert_eq!(inspected.len(), 2);
        assert_eq!(inspected[0].status.as_deref(), Some("running"));
        assert_eq!(inspected[0].compose.project.as_deref(), Some("shop"));
        assert_eq!(inspected[0].compose.service.as_deref(), Some("frontend"));
        assert_eq!(inspected[0].networks.len(), 2);
        // Networks are sorted by network name for deterministic output.
        assert_eq!(inspected[0].networks[0].network, "other");
        assert_eq!(
            inspected[0].networks[0].ip_address,
            "fd00::4".parse::<IpAddr>().ok()
        );
        assert_eq!(inspected[0].networks[1].network, "shop_default");
        assert_eq!(
            inspected[0].networks[1].ip_address,
            "172.18.0.4".parse::<IpAddr>().ok()
        );
        assert!(inspected[1].networks.is_empty());
        assert_eq!(inspected[1].compose.project, None);
    }

    #[test]
    fn rejects_malformed_inspect_lines() {
        assert!(parse_inspect_output("only-one-field\n").is_err());
        assert!(parse_inspect_output("id\trunning\tnot-json\t{}\n").is_err());
        assert!(parse_inspect_output("id\trunning\t{}\tnot-json\n").is_err());
    }

    #[test]
    fn merging_inspect_metadata_enriches_mappings_and_containers() {
        let output = concat!(
            r#"{"ID":"cccc3333dddd4444","Image":"nginx:latest","Names":"web","Ports":"0.0.0.0:8080->80/tcp","Labels":"com.docker.compose.project=shop,com.docker.compose.service=frontend","Status":"Up 5 minutes"}"#,
            "\n",
            r#"{"ID":"eeee5555ffff6666","Image":"redis:7","Names":"cache","Ports":"","Status":"Up 2 minutes"}"#
        );
        let mut parsed = parse_docker_ps_rows(output, None).unwrap();
        assert_eq!(parsed.mappings[0].container_ip, None);
        let inspected = parse_inspect_output(
            "cccc3333dddd4444\trunning\t{\"com.docker.compose.project\":\"shop\",\"com.docker.compose.service\":\"frontend\",\"com.docker.compose.project.working_dir\":\"/srv/shop\"}\t{\"shop_default\":{\"IPAddress\":\"172.18.0.4\"}}\n",
        )
        .unwrap();
        merge_inspect_metadata(&mut parsed, &inspected);
        assert_eq!(
            parsed.mappings[0].container_ip,
            Some(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4)))
        );
        assert_eq!(
            parsed.mappings[0].compose_working_dir.as_deref(),
            Some("/srv/shop")
        );
        assert_eq!(parsed.containers[0].status.as_deref(), Some("Up 5 minutes"));
        assert_eq!(
            parsed.containers[0].primary_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4)))
        );
        assert_eq!(parsed.containers[1].name, "cache");
        assert_eq!(parsed.containers[1].primary_ip(), None);
    }

    #[test]
    fn falls_back_to_short_id_when_container_name_is_missing() {
        let output = r#"{"ID":"abcdef1234567890","Image":"img","Names":"","Ports":"0.0.0.0:9000->9000/tcp"}"#;
        let mappings = parse_docker_ps_output(output, None).unwrap();
        assert_eq!(mappings[0].container_name, "abcdef123456");
    }

    #[test]
    fn invalid_json_is_reported_with_line_number() {
        let error = parse_docker_ps_output("not-json\n", None).unwrap_err();
        assert!(error.contains("line 1"));
    }

    #[test]
    fn summarizes_docker_errors_compactly() {
        let message = summarize_docker_error(
            "Cannot connect to the Docker daemon at npipe:////./pipe/dockerDesktopLinuxEngine. Is the docker daemon running?\nsecond line",
            Some(1),
        );
        assert!(message.starts_with("Cannot connect to the Docker daemon"));
        assert!(message.ends_with(['.', '!', '?']));
        assert_eq!(
            summarize_docker_error("  ", Some(125)),
            "docker exited with code 125."
        );

        let long_error = "docker endpoint lookup failed ".repeat(20);
        let truncated = summarize_docker_error(&long_error, Some(1));
        assert!(truncated.ends_with("..."));
        assert_eq!(truncated.chars().count(), 243);
    }

    fn lookup_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "portscope-docker-lookup-{}-{label}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn docker_lookup_returns_none_when_no_candidates_exist() {
        assert_eq!(find_docker_program_in(None, None), None);

        let empty = lookup_dir("empty");
        let path_os = empty.as_os_str();
        assert_eq!(find_docker_program_in(Some(path_os), Some(path_os)), None);
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn docker_lookup_prefers_path_then_program_files_fallback() {
        let root = lookup_dir("fallback");
        let path_dir = root.join("path");
        let program_files = root.join("pf");
        std::fs::create_dir_all(&path_dir).unwrap();
        let fallback = program_files
            .join("Docker")
            .join("Docker")
            .join("resources")
            .join("bin")
            .join("docker.exe");
        std::fs::create_dir_all(fallback.parent().unwrap()).unwrap();
        std::fs::write(&fallback, b"").unwrap();

        assert_eq!(
            find_docker_program_in(Some(path_dir.as_os_str()), Some(program_files.as_os_str())),
            Some(fallback.clone())
        );

        let on_path = path_dir.join("docker.exe");
        std::fs::write(&on_path, b"").unwrap();
        assert_eq!(
            find_docker_program_in(Some(path_dir.as_os_str()), Some(program_files.as_os_str())),
            Some(on_path)
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
