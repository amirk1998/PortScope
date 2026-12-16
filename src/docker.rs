use std::env;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::model::{DockerMapping, DockerSnapshot, Protocol};

const DOCKER_RUN_TIMEOUT: Duration = Duration::from_secs(4);
const DOCKER_CONTEXT_TIMEOUT: Duration = Duration::from_secs(2);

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

/// Queries Docker for the active context and running containers.
///
/// This function never fails the application: every Docker problem is returned
/// as an unavailable snapshot with a concise user-facing warning.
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

    match parse_docker_ps_output(&output.stdout, context.as_deref()) {
        Ok(mappings) => DockerSnapshot::running(context, mappings),
        Err(error) => DockerSnapshot::unavailable(
            context,
            format!(
                "Docker is unavailable{context_note}: could not parse container output ({error}). Continuing with Windows socket inspection only."
            ),
        ),
    }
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

pub fn parse_docker_ps_output(
    output: &str,
    context: Option<&str>,
) -> Result<Vec<DockerMapping>, String> {
    let mut mappings = Vec::new();
    for (index, line) in output.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let row: DockerPsRow = serde_json::from_str(line)
            .map_err(|error| format!("invalid JSON on line {}: {error}", index + 1))?;
        let container_name = row
            .names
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
            });

        for mapping in parse_ports_field(&row.ports, &container_name, &row.id, &row.image, context)
        {
            if !mappings.contains(&mapping) {
                mappings.push(mapping);
            }
        }
    }
    Ok(mappings)
}

pub fn parse_ports_field(
    ports: &str,
    container_name: &str,
    container_id: &str,
    image: &str,
    context: Option<&str>,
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
