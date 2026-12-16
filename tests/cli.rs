use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::Duration;

static TEMP_COUNTER: AtomicU32 = AtomicU32::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "portscope-cli-test-{}-{}-{}",
            std::process::id(),
            unique,
            label
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_portscope")
}

fn run(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("failed to execute portscope")
}

fn run_in(directory: &Path, args: &[&str]) -> Output {
    Command::new(binary())
        .current_dir(directory)
        .args(args)
        .output()
        .expect("failed to execute portscope")
}

fn run_with_appdata(appdata: &Path, args: &[&str]) -> Output {
    Command::new(binary())
        .env("APPDATA", appdata)
        .args(args)
        .output()
        .expect("failed to execute portscope")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout must be valid UTF-8")
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_success(output: &Output) -> String {
    assert!(
        output.status.success(),
        "expected success, got {:?}\nstderr: {}\nstdout: {}",
        output.status.code(),
        stderr_text(output),
        stdout_text(output)
    );
    stdout_text(output)
}

fn only_file(directory: &Path) -> PathBuf {
    let entries: Vec<PathBuf> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "expected exactly one file in {}, found {entries:?}",
        directory.display()
    );
    entries.into_iter().next().unwrap()
}

fn assert_default_stamp(name: &str, prefix: &str, extension: &str) {
    let expected_start = format!("portscope-{prefix}-");
    assert!(
        name.starts_with(&expected_start),
        "unexpected filename '{name}', expected prefix '{expected_start}'"
    );
    assert!(
        name.ends_with(extension),
        "unexpected filename '{name}', expected extension '{extension}'"
    );
    let stamp = &name[expected_start.len()..name.len() - extension.len()];
    assert_eq!(stamp.len(), 15, "unexpected timestamp in '{name}'");
    assert!(
        stamp.chars().enumerate().all(|(index, ch)| if index == 8 {
            ch == '-'
        } else {
            ch.is_ascii_digit()
        }),
        "timestamp '{stamp}' does not match YYYYMMDD-HHMMSS"
    );
}

#[test]
fn help_and_version_describe_the_cli() {
    let help = assert_success(&run(&["--help"]));
    assert!(help.contains("Usage: portscope"));
    assert!(help.contains("occupied"));
    assert!(help.contains("free"));
    assert!(help.contains("inspect"));
    assert!(help.contains("export"));
    assert!(help.contains("--no-color"));
    assert!(help.contains("--no-docker"));
    assert!(help.contains("--context"));
    assert!(help.contains("Examples:"));

    let version = assert_success(&run(&["--version"]));
    assert_eq!(version.trim(), "portscope 1.1.0");
}

#[test]
fn overview_works_without_docker_and_emits_no_ansi_when_piped() {
    let output = run(&["--no-docker", "--no-color"]);
    let stdout = assert_success(&output);
    assert!(
        stderr_text(&output).is_empty(),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    assert!(stdout.contains("PORTSCOPE 1.1.0 - Windows port inspector"));
    assert!(stdout.contains("SYSTEM INFORMATION"));
    assert!(stdout.contains("Host"));
    assert!(stdout.contains("System"));
    assert!(stdout.contains("Snapshot"));
    assert!(stdout.contains("Disabled (--no-docker) - Windows socket inspection only"));
    assert!(stdout.contains("OCCUPIED PORTS"));
    assert!(stdout.contains("TCP listeners, bound UDP sockets, and Docker-published ports"));
    assert!(stdout.contains("SUMMARY"));
    assert!(stdout.contains("TCP listeners"));
    assert!(stdout.contains("UDP bound sockets"));
    assert!(
        !stdout.contains('\x1b'),
        "captured stdout must not contain ANSI escapes"
    );
}

#[test]
fn occupied_compact_and_detailed_views_work_on_live_socket_tables() {
    let compact = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "occupied",
        "--proto",
        "tcp",
    ]));
    assert!(compact.starts_with("OCCUPIED PORTS\n"));
    assert!(compact.contains("Scope"));
    assert!(compact.contains("TCP"));
    assert!(compact.contains("PROTO"));
    assert!(compact.contains("LOCAL ADDRESS"));
    assert!(compact.contains("LISTENING"));
    assert!(!compact.contains("REMOTE ADDRESS"));
    assert!(!compact.contains('\x1b'));

    let detailed = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "occupied",
        "--detailed",
    ]));
    assert!(detailed.contains("FAMILY"));
    assert!(detailed.contains("REMOTE ADDRESS"));
    assert!(detailed.contains("TCP + UDP"));
    assert!(!detailed.contains('\x1b'));

    let udp = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "occupied",
        "--proto",
        "udp",
    ]));
    assert!(udp.contains("Scope"));
    assert!(udp.contains("UDP"));
    assert!(udp.contains("BOUND"));
}

#[test]
fn free_command_reports_ranges_and_bindability_caveat() {
    let custom = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "free",
        "--range",
        "65000-65010",
        "--proto",
        "both",
    ]));
    assert!(custom.starts_with("AVAILABLE PORTS\n"));
    assert!(custom.contains("Requested range"));
    assert!(custom.contains("65000-65010"));
    assert!(custom.contains("TCP + UDP"));
    assert!(custom.contains("TCP - NOT CURRENTLY BOUND"));
    assert!(custom.contains("UDP - NOT CURRENTLY BOUND"));
    assert!(custom.contains("Windows socket table only (Docker disabled)"));
    assert!(custom.contains("not a guarantee"));
    assert!(custom.contains("Windows excluded port ranges, permissions"));
    assert!(!custom.contains('\x1b'));

    let default_range = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "free",
        "--proto",
        "tcp",
    ]));
    assert!(default_range.contains("1024-65535"));
    assert!(default_range.contains("TCP - NOT CURRENTLY BOUND"));
    assert!(!default_range.contains("UDP - NOT CURRENTLY BOUND"));
}

#[test]
fn inspect_handles_absent_ports_gracefully() {
    let output = run(&["--no-docker", "--no-color", "inspect", "65534"]);
    let stdout = assert_success(&output);
    assert!(stdout.starts_with("INSPECT PORT 65534\n"));
    assert!(stdout.contains("Protocol filter"));
    assert!(
        stdout.contains("No local endpoints found for port 65534 (TCP + UDP) in this snapshot.")
            || stdout.contains("Local endpoint"),
        "unexpected inspect output: {stdout}"
    );
    assert!(!stdout.contains('\x1b'));
}

#[test]
fn unavailable_docker_degrades_to_socket_inspection_with_a_concise_warning() {
    let output = run(&[
        "--no-color",
        "--context",
        "portscope-missing-context",
        "occupied",
        "--proto",
        "tcp",
    ]);
    let stdout = assert_success(&output);
    let stderr = stderr_text(&output);

    assert!(
        stderr.contains("portscope: warning:") && stderr.contains("Docker"),
        "expected a Docker warning, got: {stderr}"
    );
    assert!(
        stderr.contains("unavailable") || stderr.contains("not found"),
        "expected the warning to explain the fallback, got: {stderr}"
    );
    assert!(!stderr.contains("panicked"));
    assert!(stdout.contains("OCCUPIED PORTS"));
    assert!(stdout.contains("Unavailable - Windows socket inspection only"));
    assert!(stdout.contains("LISTENING"));
    assert!(!stdout.contains('\x1b'));
}

#[test]
fn invalid_inputs_fail_with_clear_messages() {
    let port_zero = run(&["inspect", "0"]);
    assert!(!port_zero.status.success());
    let stderr = stderr_text(&port_zero);
    assert!(stderr.contains("out of range"), "stderr: {stderr}");
    assert!(stderr.contains("1 and 65535"), "stderr: {stderr}");

    let bad_range = run(&["free", "--range", "9000-3000"]);
    assert!(!bad_range.status.success());
    let stderr = stderr_text(&bad_range);
    assert!(stderr.contains("greater than"), "stderr: {stderr}");

    let zero_range = run(&["free", "--range", "0-10"]);
    assert!(!zero_range.status.success());
    assert!(stderr_text(&zero_range).contains("1 and 65535"));

    let bad_export_range = run(&["export", "--scope", "occupied", "--range", "3000-3001"]);
    assert!(!bad_export_range.status.success());
    let stderr = stderr_text(&bad_export_range);
    assert!(
        stderr.contains("--range is only valid with --scope free"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("panicked"));

    let bad_all_states = run(&["export", "--scope", "free", "--all-states"]);
    assert!(!bad_all_states.status.success());
    let stderr = stderr_text(&bad_all_states);
    assert!(
        stderr.contains("--all-states is only valid with --scope occupied"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("panicked"));

    let unknown = run(&["occupied", "--does-not-exist"]);
    assert!(!unknown.status.success());
    assert!(!stderr_text(&unknown).contains("panicked"));
}

#[test]
fn export_markdown_detailed_to_explicit_file() {
    let dir = TempDir::new("export-md");
    let target = dir.path().join("ports.md");
    let target_text = target.to_string_lossy().into_owned();
    let stdout = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "export",
        "--format",
        "md",
        "--detail",
        "detailed",
        "--output",
        &target_text,
    ]));
    assert!(stdout.contains("Exported occupied detailed report (Markdown,"));
    assert!(target.is_file());

    let content = fs::read_to_string(&target).unwrap();
    assert!(content.starts_with("# Portscope Report - Occupied Ports\n"));
    assert!(content.contains("- Scope: occupied"));
    assert!(content.contains("- Detail: detailed"));
    assert!(
        content
            .contains("- View: all TCP states and bound UDP sockets, plus Docker-published ports")
    );
    assert!(content.contains("- Docker: Disabled (--no-docker)"));
    assert!(content.contains("- Basis: Windows socket table only (Docker disabled)"));
    assert!(content.contains("## Occupied Entries"));
    assert!(content.contains(
        "| Protocol | Family | Local address | Remote address | State | PID | Process | Executable path | Docker | Container | Container ID | Image | Host endpoint | Container port | Context | Source |"
    ));
    assert!(!content.contains('\x1b'));
    assert!(!content.starts_with('\u{feff}'));
}

#[test]
fn export_csv_free_into_existing_directory_uses_default_filename() {
    let dir = TempDir::new("export-csv-dir");
    let dir_text = dir.path().to_string_lossy().into_owned();
    let stdout = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "export",
        "--scope",
        "free",
        "--range",
        "1-65535",
        "--format",
        "csv",
        "--detail",
        "minimal",
        "--output",
        &dir_text,
    ]));
    assert!(stdout.contains("Exported free minimal report (CSV,"));

    let file = only_file(dir.path());
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    assert_default_stamp(&name, "free-minimal", ".csv");

    let content = fs::read_to_string(&file).unwrap();
    assert!(!content.starts_with('\u{feff}'));
    assert!(!content.contains('\r'));
    assert_eq!(
        content.lines().next().unwrap(),
        "protocol,range_start,range_end,port_count,status"
    );

    let mut reader = csv::Reader::from_reader(content.as_bytes());
    let headers: Vec<String> = reader
        .headers()
        .unwrap()
        .iter()
        .map(str::to_string)
        .collect();
    assert_eq!(
        headers,
        vec![
            "protocol",
            "range_start",
            "range_end",
            "port_count",
            "status"
        ]
    );
    let records: Vec<csv::StringRecord> = reader.records().map(Result::unwrap).collect();
    assert!(!records.is_empty(), "expected at least one free range");
    for record in &records {
        assert_eq!(record.get(0), Some("tcp"));
        assert_eq!(record.get(4), Some("not_currently_bound"));
        let start: u32 = record.get(1).unwrap().parse().unwrap();
        let end: u32 = record.get(2).unwrap().parse().unwrap();
        let count: u32 = record.get(3).unwrap().parse().unwrap();
        assert!(start <= end);
        assert_eq!(count, end - start + 1);
    }
}

#[test]
fn export_txt_detailed_free_creates_nested_directory_from_trailing_separator() {
    let dir = TempDir::new("export-txt-nested");
    let nested = dir.path().join("nested").join("reports");
    let output_arg = format!("{}\\", nested.display());
    let stdout = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "export",
        "--scope",
        "free",
        "--range",
        "65000-65010",
        "--proto",
        "both",
        "--format",
        "txt",
        "--detail",
        "detailed",
        "--output",
        &output_arg,
    ]));
    assert!(nested.is_dir());
    assert!(stdout.contains("Exported free detailed report (TXT,"));

    let file = only_file(&nested);
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    assert_default_stamp(&name, "free-detailed", ".txt");

    let content = fs::read_to_string(&file).unwrap();
    assert!(content.starts_with("PORTSCOPE REPORT - AVAILABLE PORTS (DETAILED)\n"));
    assert!(content.contains("Scope"));
    assert!(content.contains("Requested range"));
    assert!(content.contains("65000-65010"));
    assert!(content.contains("TCP - NOT CURRENTLY BOUND"));
    assert!(content.contains("UDP - NOT CURRENTLY BOUND"));
    assert!(
        content.contains("Note: \"free\" means not currently bound or published in this snapshot")
    );
    assert!(!content.contains('\x1b'));
}

#[test]
fn export_uses_predictable_default_filename_in_current_directory() {
    let dir = TempDir::new("export-default-name");
    let stdout = assert_success(&run_in(
        dir.path(),
        &[
            "--no-docker",
            "--no-color",
            "export",
            "--scope",
            "occupied",
            "--proto",
            "tcp",
            "--format",
            "txt",
        ],
    ));
    assert!(stdout.contains("Exported occupied minimal report (TXT,"));

    let file = only_file(dir.path());
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    assert_default_stamp(&name, "occupied-minimal", ".txt");

    let content = fs::read_to_string(&file).unwrap();
    assert!(content.starts_with("PORTSCOPE - OCCUPIED PORTS\n"));
    assert!(content.contains("PROTO | LOCAL ADDRESS | STATE | PID | PROCESS | DOCKER | CONTAINER | CONTAINER PORT | IMAGE"));
    assert!(!content.contains('\x1b'));
    assert!(!content.starts_with('\u{feff}'));
}

#[test]
fn export_rejects_invalid_range_and_format_values_before_scanning() {
    let bad_format = run(&["export", "--format", "xml"]);
    assert!(!bad_format.status.success());
    let stderr = stderr_text(&bad_format);
    assert!(stderr.contains("invalid value"), "stderr: {stderr}");
    assert!(stderr.contains("txt"), "stderr: {stderr}");
    assert!(stderr.contains("md"), "stderr: {stderr}");
    assert!(stderr.contains("csv"), "stderr: {stderr}");

    let bad_detail = run(&["export", "--detail", "verbose"]);
    assert!(!bad_detail.status.success());
    assert!(stderr_text(&bad_detail).contains("invalid value"));
}

fn overall_status(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|line| {
            let rest = line.trim_start().strip_prefix("Overall status")?;
            let (_, value) = rest.split_once(':')?;
            Some(value.trim().to_string())
        })
        .unwrap_or_default()
}

#[test]
fn check_diagnoses_tcp_and_udp_ports_dynamically() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp.local_addr().unwrap().port().to_string();
    let occupied = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "check",
        &tcp_port,
        "--protocol",
        "tcp",
        "--address",
        "127.0.0.1",
    ]));
    for heading in [
        "PORT DIAGNOSTICS",
        "RESULT",
        "CONFLICT DETAILS",
        "ANALYSIS",
        "RECOMMENDATION",
    ] {
        assert!(
            occupied.contains(heading),
            "missing section {heading}: {occupied}"
        );
    }
    assert_eq!(overall_status(&occupied), "OCCUPIED", "{occupied}");
    assert!(occupied.contains(&format!("127.0.0.1:{tcp_port}")));
    assert!(occupied.contains(&format!("(PID {})", std::process::id())));
    assert!(occupied.contains("this check does not reserve the port"));
    assert!(!occupied.contains('\x1b'));

    // The same numeric port on UDP must not be reported as occupied by the TCP listener.
    let udp_same_port = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "check",
        &tcp_port,
        "--protocol",
        "udp",
        "--address",
        "127.0.0.1",
    ]));
    let udp_status = overall_status(&udp_same_port);
    assert_ne!(udp_status, "OCCUPIED", "{udp_same_port}");
    assert!(
        matches!(
            udp_status.as_str(),
            "BINDABLE_AT_CHECK_TIME" | "EXCLUDED" | "BIND_FAILED" | "UNKNOWN"
        ),
        "unexpected UDP status '{udp_status}': {udp_same_port}"
    );

    let numeric_port: u16 = tcp_port.parse().unwrap();
    drop(tcp);
    let bindable = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "check",
        &numeric_port.to_string(),
        "--protocol",
        "tcp",
        "--address",
        "127.0.0.1",
    ]));
    assert_eq!(
        overall_status(&bindable),
        "BINDABLE_AT_CHECK_TIME",
        "{bindable}"
    );
    assert!(bindable.contains("does not reserve the port"));

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = udp.local_addr().unwrap().port().to_string();
    let udp_occupied = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "check",
        &udp_port,
        "--protocol",
        "udp",
        "--address",
        "127.0.0.1",
    ]));
    assert_eq!(overall_status(&udp_occupied), "OCCUPIED", "{udp_occupied}");
    drop(udp);

    let ipv6 = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "check",
        "65010",
        "--protocol",
        "tcp",
        "--address",
        "::1",
    ]));
    assert!(ipv6.contains("::1 (IPv6)"));
    assert!(matches!(
        overall_status(&ipv6).as_str(),
        "OCCUPIED" | "EXCLUDED" | "BINDABLE_AT_CHECK_TIME" | "BIND_FAILED" | "UNKNOWN"
    ));
}

#[test]
fn check_rejects_invalid_address_and_protocol_inputs() {
    let bad_address = run(&["--no-color", "check", "65010", "--address", "not-an-ip"]);
    assert!(!bad_address.status.success());
    let stderr = stderr_text(&bad_address);
    assert!(stderr.contains("invalid bind address"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));

    let bad_protocol = run(&["--no-color", "check", "65010", "--protocol", "sctp"]);
    assert!(!bad_protocol.status.success());
    assert!(stderr_text(&bad_protocol).contains("invalid value"));
}

#[test]
fn reserved_reports_os_exclusions_and_keeps_probe_results_separate() {
    let tcp = assert_success(&run(&["--no-color", "reserved", "--protocol", "tcp"]));
    assert!(tcp.starts_with("WINDOWS EXCLUDED PORT RANGES\n"));
    assert!(tcp.contains("Scope  : TCP"));
    assert!(tcp.contains("IPV4 TCP EXCLUDED RANGES"));
    assert!(tcp.contains("IPV6 TCP EXCLUDED RANGES"));
    assert!(tcp.contains("ADMINISTERED"));
    assert!(tcp.contains("SUMMARY"));
    assert!(tcp.contains("Socket occupancy      : not part of this list"));
    assert!(tcp.contains("Bind probe results    : not part of this list"));
    assert!(tcp.contains("dynamic"));
    assert!(!tcp.contains("UDP EXCLUDED RANGES"));
    assert!(!tcp.contains('\x1b'));

    let udp = assert_success(&run(&["--no-color", "reserved", "--protocol", "udp"]));
    assert!(udp.contains("Scope  : UDP"));
    assert!(udp.contains("IPV4 UDP EXCLUDED RANGES"));
    assert!(udp.contains("IPV6 UDP EXCLUDED RANGES"));
    assert!(!udp.contains("TCP EXCLUDED RANGES"));
}

#[test]
fn interfaces_reports_adapters_and_wildcard_semantics() {
    let stdout = assert_success(&run(&["--no-color", "interfaces"]));
    assert!(stdout.starts_with("NETWORK INTERFACES\n"));
    assert!(stdout.contains("GetAdaptersAddresses"));
    assert!(stdout.contains("IPV4"));
    assert!(stdout.contains("IPV6"));
    assert!(stdout.contains("Loopback Pseudo-Interface 1"));
    assert!(stdout.contains("127.0.0.1"));
    assert!(stdout.contains("never assigned to a single adapter"));
    assert!(!stdout.contains('\x1b'));
}

#[test]
fn docker_command_degrades_gracefully_for_an_unavailable_context() {
    let output = run(&[
        "--no-color",
        "--context",
        "portscope-missing-context",
        "docker",
    ]);
    let stdout = assert_success(&output);
    let stderr = stderr_text(&output);
    assert!(stderr.contains("portscope: warning:"), "stderr: {stderr}");
    assert!(stderr.contains("Docker is unavailable"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));
    assert!(stdout.starts_with("DOCKER INSPECTION\n"));
    assert!(stdout.contains("Status              : Unavailable"));
    assert!(stdout.contains("portscope-missing-context"));
    assert!(stdout.contains("not the same as having no containers"));
    assert!(stdout.contains("reported separately from Windows socket ownership"));
    assert!(!stdout.contains('\x1b'));
}

#[test]
fn watch_runs_finite_iterations_and_validates_intervals() {
    let output = run(&[
        "--no-docker",
        "--no-color",
        "watch",
        "--interval",
        "0.05",
        "--protocol",
        "tcp",
        "--iterations",
        "2",
    ]);
    let stdout = assert_success(&output);
    let stderr = stderr_text(&output);
    assert!(!stderr.contains('\x1b'), "stderr: {stderr:?}");
    assert!(!stdout.contains('\x1b'), "stdout: {stdout:?}");
    assert!(
        stderr.contains("PortScope watch: protocol TCP"),
        "unexpected watch status: {stderr:?}"
    );
    assert!(stderr.contains("Docker disabled"), "{stderr:?}");
    assert!(stderr.contains("baseline:"), "{stderr:?}");
    assert!(stderr.contains("occupied endpoint(s)"), "{stderr:?}");

    let bad_interval = run(&[
        "--no-color",
        "--no-docker",
        "watch",
        "--interval",
        "0",
        "--iterations",
        "1",
    ]);
    assert!(!bad_interval.status.success());
    assert!(stderr_text(&bad_interval).contains("greater than 0"));

    let bad_iterations = run(&[
        "--no-color",
        "--no-docker",
        "watch",
        "--interval",
        "0.05",
        "--iterations",
        "0",
    ]);
    assert!(!bad_iterations.status.success());
    assert!(stderr_text(&bad_iterations).contains("at least 1"));
}

#[test]
fn watch_emits_events_for_ports_that_appear_after_the_baseline() {
    let child = Command::new(binary())
        .args([
            "--no-docker",
            "--no-color",
            "watch",
            "--interval",
            "1.0",
            "--protocol",
            "tcp",
            "--iterations",
            "2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to start portscope watch");
    thread::sleep(Duration::from_millis(500));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let output = child.wait_with_output().expect("watch did not exit");
    assert_success(&output);
    let stdout = stdout_text(&output);
    let stderr = stderr_text(&output);
    assert!(stderr.contains("baseline:"), "stderr: {stderr}");
    assert!(
        stdout.contains("NEW PORT DETECTED"),
        "expected a new-port event, stdout: {stdout:?}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains(&format!("127.0.0.1:{port}")),
        "expected the dynamic listener in watch output: {stdout:?}"
    );
    assert!(!stdout.contains('\x1b'));
    drop(listener);
}

#[test]
fn search_and_occupied_filters_match_a_dynamic_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let port_text = port.to_string();
    let range_text = format!("{port}-{port}");
    let pid_text = std::process::id().to_string();
    let exe_name = std::env::current_exe()
        .unwrap()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_ascii_lowercase();

    let filtered = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "occupied",
        "--protocol",
        "tcp",
        "--port",
        &port_text,
        "--port-range",
        &range_text,
        "--address",
        "127.0.0.1",
        "--family",
        "ipv4",
        "--process",
        &exe_name,
        "--pid",
        &pid_text,
        "--state",
        "listen",
    ]));
    assert!(filtered.starts_with("OCCUPIED PORTS\n"));
    assert!(filtered.contains("Filters"));
    assert!(filtered.contains(&format!("127.0.0.1:{port}")));
    assert!(filtered.contains("LISTENING"));
    assert!(!filtered.contains('\x1b'));

    let searched = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "search",
        &port_text,
        "--protocol",
        "tcp",
    ]));
    assert!(searched.starts_with("SEARCH RESULTS\n"));
    assert!(searched.contains(&format!("127.0.0.1:{port}")));
    assert!(searched.contains("LISTENING"));
    assert!(!searched.contains('\x1b'));

    let missing = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "search",
        "zzz-no-such-portscope-token",
    ]));
    assert!(missing.contains("No occupied ports matched"));

    let conflicting = run(&[
        "--no-docker",
        "--no-color",
        "occupied",
        "--port",
        &port_text,
        "--port-range",
        "1-2",
    ]);
    assert!(!conflicting.status.success());
    assert!(stderr_text(&conflicting).contains("outside --port-range"));

    let empty_process = run(&["--no-docker", "--no-color", "occupied", "--process", "   "]);
    assert!(!empty_process.status.success());
    assert!(stderr_text(&empty_process).contains("--process cannot be empty"));
}

#[test]
fn profiles_support_builtins_and_validated_user_configuration() {
    let appdata = TempDir::new("empty-appdata");
    let builtins = assert_success(&run_with_appdata(
        appdata.path(),
        &["--no-color", "--no-docker", "profile", "list"],
    ));
    assert!(builtins.starts_with("PROFILES\n") || builtins.starts_with("PORT PROFILES\n"));
    for name in ["development", "databases", "docker", "backend", "frontend"] {
        assert!(builtins.contains(name), "missing built-in profile {name}");
    }
    assert!(builtins.contains("not found; built-in profiles only"));
    assert!(builtins.contains("do not reserve"));

    let dir = TempDir::new("profiles-config");
    let config = dir.path().join("profiles.toml");
    fs::write(
        &config,
        "[profiles.custom]\ndescription = \"Local UDP test profile\"\nports = [65010, \"65011-65012\"]\nprotocol = \"udp\"\ndetailed = true\n",
    )
    .unwrap();
    let config_text = config.to_string_lossy().into_owned();
    let original = fs::read(&config).unwrap();

    let listed = assert_success(&run(&[
        "--no-color",
        "--no-docker",
        "--config",
        &config_text,
        "profile",
        "list",
    ]));
    assert!(listed.contains("custom"));
    assert!(listed.contains("Local UDP test profile"));
    assert!(listed.contains("User profiles     : 1"));
    assert!(listed.contains("(loaded)"));

    let shown = assert_success(&run(&[
        "--no-color",
        "--no-docker",
        "--config",
        &config_text,
        "profile",
        "show",
        "custom",
    ]));
    assert!(shown.starts_with("PROFILE CUSTOM\n"));
    assert!(shown.contains("Local UDP test profile"));
    assert!(shown.contains("65010, 65011-65012"));
    assert!(shown.contains("Protocol      : UDP"));
    assert!(shown.contains("Detailed view : true"));
    assert!(shown.contains("never reserves"));

    let ran = assert_success(&run(&[
        "--no-color",
        "--no-docker",
        "--config",
        &config_text,
        "profile",
        "custom",
    ]));
    assert!(ran.starts_with("PROFILE CUSTOM\n"));
    assert!(ran.contains("Effective protocol : UDP"));
    assert!(ran.contains("Effective view     : detailed"));
    assert!(ran.contains("do not reserve"));

    let missing = run(&[
        "--no-color",
        "--no-docker",
        "--config",
        &config_text,
        "profile",
        "does-not-exist",
    ]);
    assert!(!missing.status.success());
    let stderr = stderr_text(&missing);
    assert!(stderr.contains("was not found"), "stderr: {stderr}");
    assert!(stderr.contains("available profiles"), "stderr: {stderr}");

    assert_eq!(
        fs::read(&config).unwrap(),
        original,
        "profile commands must never modify user configuration"
    );

    let malformed = dir.path().join("malformed.toml");
    fs::write(&malformed, "profiles = [not valid toml\n").unwrap();
    let malformed_text = malformed.to_string_lossy().into_owned();
    let bad = run(&[
        "--no-color",
        "--no-docker",
        "--config",
        &malformed_text,
        "profile",
        "list",
    ]);
    assert!(!bad.status.success());
    let stderr = stderr_text(&bad);
    assert!(
        stderr.contains("failed to parse config file"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("malformed.toml"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));

    let bad_port = dir.path().join("bad-port.toml");
    fs::write(
        &bad_port,
        "[profiles.broken]\ndescription = \"Out of range\"\nports = [70000]\n",
    )
    .unwrap();
    let bad_port_text = bad_port.to_string_lossy().into_owned();
    let invalid = run(&[
        "--no-color",
        "--no-docker",
        "--config",
        &bad_port_text,
        "profile",
        "list",
    ]);
    assert!(!invalid.status.success());
    let stderr = stderr_text(&invalid);
    assert!(
        stderr.contains("invalid profile 'broken'"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("out of range"), "stderr: {stderr}");
}

#[test]
fn export_json_is_valid_versioned_and_machine_readable() {
    let dir = TempDir::new("export-json");
    let target = dir.path().join("ports.json");
    let target_text = target.to_string_lossy().into_owned();
    let stdout = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "export",
        "--format",
        "json",
        "--detail",
        "detailed",
        "--protocol",
        "tcp",
        "--output",
        &target_text,
    ]));
    assert!(stdout.contains("Exported occupied detailed report (JSON,"));
    let content = fs::read_to_string(&target).unwrap();
    assert!(content.ends_with('\n'));
    assert!(!content.contains('\x1b'));
    assert!(!content.contains("Exported occupied"));

    let value: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert_eq!(value["schema_version"], "1.0");
    assert_eq!(value["document_type"], "export");
    assert_eq!(value["snapshot_name"], serde_json::Value::Null);
    let generated_at = value["generated_at"].as_str().unwrap();
    assert!(generated_at.contains('T') && generated_at.ends_with('Z'));
    assert!(value["system"]["hostname"].is_string());
    assert!(value["system"]["operating_system"].is_string());
    assert_eq!(value["filters"]["scope"], "occupied");
    assert_eq!(value["filters"]["protocol"], "tcp");
    assert_eq!(value["filters"]["detail"], "detailed");
    assert!(value["filters"]["all_states"].as_bool() == Some(true));
    assert!(value["filters"]["requested_range"].is_null());
    assert_eq!(value["docker"]["status"], "disabled");
    assert!(value["docker"]["context"].is_null());
    assert!(value["docker"]["warning"].is_null());
    assert!(value["docker"]["containers"].is_array());
    assert!(value["docker"]["mappings"].is_array());

    let ports = value["ports"].as_array().unwrap();
    assert!(!ports.is_empty(), "expected occupied TCP ports");
    for port in ports {
        assert_eq!(port["protocol"], "tcp");
        assert!(matches!(
            port["address_family"].as_str(),
            Some("ipv4" | "ipv6")
        ));
        assert!(port["local_address"].is_string());
        assert!(port["local_port"].is_u64());
        assert!(port["local_scope_id"].is_u64());
        assert!(port["remote_port"].is_u64() || port["remote_port"].is_null());
        assert!(port["state"].is_string());
        assert!(port["source"].is_string());
        assert!(port["process"].is_object() || port["process"].is_null());
        for key in [
            "remote_address",
            "interface_scope",
            "interface",
            "docker_mappings",
        ] {
            assert!(port.get(key).is_some(), "missing key {key}");
        }
    }
    assert!(value["network_interfaces"].is_array());
    assert!(value["excluded_port_ranges"].is_array());
    assert!(value["free_ranges"].is_array());
    assert!(value["free_ranges"].as_array().unwrap().is_empty());
}

#[test]
fn export_json_supports_free_scope_and_rejects_conflicting_docker_flags() {
    let dir = TempDir::new("export-json-free");
    let target = dir.path().join("free.json");
    let target_text = target.to_string_lossy().into_owned();
    let stdout = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "export",
        "--scope",
        "free",
        "--range",
        "65000-65010",
        "--protocol",
        "both",
        "--format",
        "json",
        "--output",
        &target_text,
    ]));
    assert!(stdout.contains("Exported free minimal report (JSON,"));
    let content = fs::read_to_string(&target).unwrap();
    let value: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert_eq!(value["schema_version"], "1.0");
    assert_eq!(value["filters"]["scope"], "free");
    assert_eq!(value["filters"]["protocol"], "both");
    assert_eq!(value["filters"]["detail"], "minimal");
    assert!(value["filters"]["all_states"].as_bool() == Some(false));
    assert_eq!(value["filters"]["requested_range"]["start"], 65000);
    assert_eq!(value["filters"]["requested_range"]["end"], 65010);
    assert!(value["ports"].as_array().unwrap().is_empty());

    let free_ranges = value["free_ranges"].as_array().unwrap();
    assert!(!free_ranges.is_empty());
    let protocols: std::collections::BTreeSet<&str> = free_ranges
        .iter()
        .map(|range| range["protocol"].as_str().unwrap())
        .collect();
    assert_eq!(protocols, std::collections::BTreeSet::from(["tcp", "udp"]));
    for range in free_ranges {
        let start = range["start"].as_u64().unwrap();
        let end = range["end"].as_u64().unwrap();
        assert!(start >= 65000 && end <= 65010 && start <= end);
        assert_eq!(range["port_count"].as_u64(), Some(end - start + 1));
        assert_eq!(range["status"], "not_currently_bound");
    }

    let conflict = run(&[
        "--no-docker",
        "--no-color",
        "export",
        "--format",
        "json",
        "--docker",
    ]);
    assert!(!conflict.status.success());
    assert!(stderr_text(&conflict).contains("--docker conflicts with --no-docker"));
}

#[test]
fn snapshots_capture_list_show_and_diff_dynamic_changes() {
    let dir = TempDir::new("snapshot-lifecycle");
    let dir_text = dir.path().to_string_lossy().into_owned();

    let saved_before = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "save",
        "before",
    ]));
    assert!(saved_before.contains("Saved snapshot 'before'"));
    let before_path = dir.path().join("before.json");
    assert!(before_path.is_file());
    let before_raw = fs::read_to_string(&before_path).unwrap();
    assert!(!before_raw.contains('\x1b'));
    let before_doc: serde_json::Value = serde_json::from_str(&before_raw).unwrap();
    assert_eq!(before_doc["schema_version"], "1.0");
    assert_eq!(before_doc["document_type"], "snapshot");
    assert_eq!(before_doc["snapshot_name"], "before");
    assert_eq!(before_doc["docker"]["status"], "disabled");
    assert!(before_doc["ports"].is_array());
    assert!(before_doc["excluded_port_ranges"].is_array());
    assert!(before_doc["network_interfaces"].is_array());
    assert!(before_doc["system"]["hostname"].is_string());
    assert!(before_doc["generated_at"].as_str().unwrap().ends_with('Z'));
    for port in before_doc["ports"].as_array().unwrap() {
        for key in [
            "protocol",
            "address_family",
            "local_address",
            "local_port",
            "state",
            "process",
            "docker_mappings",
            "interface_scope",
        ] {
            assert!(port.get(key).is_some(), "missing key {key}");
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let saved_after = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "save",
        "after",
    ]));
    assert!(saved_after.contains("Saved snapshot 'after'"));
    assert!(dir.path().join("after.json").is_file());

    let custom_path = dir.path().join("custom-after.json");
    let custom_text = custom_path.to_string_lossy().into_owned();
    let saved_custom = assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "save",
        "extra",
        "--output",
        &custom_text,
    ]));
    assert!(saved_custom.contains("Saved snapshot 'extra'"));
    assert!(custom_path.is_file());
    assert!(!dir.path().join("extra.json").exists());
    let custom_shown = assert_success(&run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "show",
        &custom_text,
        "--json",
    ]));
    let custom_value: serde_json::Value = serde_json::from_str(&custom_shown).unwrap();
    assert_eq!(custom_value["document_type"], "snapshot");
    assert_eq!(custom_value["snapshot_name"], "extra");

    let listed = assert_success(&run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "list",
    ]));
    assert!(listed.starts_with("SNAPSHOTS\n"));
    assert!(listed.contains("before"));
    assert!(listed.contains("OK"));
    assert!(listed.contains("Invalid files   : 0"));

    let shown = assert_success(&run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "show",
        "before",
    ]));
    assert!(shown.starts_with("SNAPSHOT before\n"));
    assert!(shown.contains("Schema version     : 1.0"));
    assert!(shown.contains("Document type      : snapshot"));
    assert!(shown.contains("OCCUPIED PORTS"));
    assert!(shown.contains("DOCKER"));
    assert!(shown.contains("NETWORK INTERFACES"));

    let shown_json = assert_success(&run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "show",
        "before",
        "--json",
    ]));
    let shown_value: serde_json::Value = serde_json::from_str(&shown_json).unwrap();
    assert_eq!(shown_value["document_type"], "snapshot");
    assert_eq!(shown_value["snapshot_name"], "before");

    let diff = assert_success(&run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "diff",
        "before",
        "after",
    ]));
    assert!(diff.starts_with("SNAPSHOT DIFF\n"));
    assert!(diff.contains("Compatible : yes"));
    assert!(diff.contains("NEWLY OCCUPIED"));
    assert!(diff.contains(&format!("127.0.0.1:{port}")));
    assert!(
        diff.contains(
            "Endpoint identity: protocol + address family + local IP address + local port"
        )
    );
    assert!(!diff.contains('\x1b'));

    let diff_json = assert_success(&run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "diff",
        "before",
        "after",
        "--json",
    ]));
    let diff_value: serde_json::Value = serde_json::from_str(&diff_json).unwrap();
    assert_eq!(diff_value["schema_version"], "1.0");
    assert_eq!(diff_value["document_type"], "diff");
    assert!(diff_value["compatible"].as_bool() == Some(true));
    let added = diff_value["newly_occupied"].as_array().unwrap();
    assert!(
        added.iter().any(|record| {
            record["protocol"] == "tcp"
                && record["address_family"] == "ipv4"
                && record["local_address"] == "127.0.0.1"
                && record["local_port"].as_u64() == Some(u64::from(port))
        }),
        "dynamic listener not found in diff: {diff_json}"
    );
    let recorded = added
        .iter()
        .find(|record| record["local_port"].as_u64() == Some(u64::from(port)))
        .unwrap();
    let processes = recorded["processes"].as_array().unwrap();
    assert!(
        processes
            .iter()
            .any(|process| { process["pid"].as_u64() == Some(u64::from(std::process::id())) })
    );
    assert!(diff_value["summary"]["newly_occupied"].as_u64().unwrap() >= 1);

    // Comparing a snapshot with itself reports no changes.
    let same = assert_success(&run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "diff",
        "before",
        "before",
    ]));
    assert!(same.contains("Changes detected        : no"));
    drop(listener);
}

#[test]
fn snapshots_never_overwrite_and_report_invalid_or_missing_entries() {
    let dir = TempDir::new("snapshot-errors");
    let dir_text = dir.path().to_string_lossy().into_owned();
    assert_success(&run(&[
        "--no-docker",
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "save",
        "baseline",
    ]));
    let path = dir.path().join("baseline.json");
    let original = fs::read(&path).unwrap();

    let duplicate = run(&[
        "--no-docker",
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "save",
        "baseline",
    ]);
    assert!(!duplicate.status.success());
    let stderr = stderr_text(&duplicate);
    assert!(stderr.contains("already exists"), "stderr: {stderr}");
    assert!(stderr.contains("never overwritten"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));
    assert_eq!(
        fs::read(&path).unwrap(),
        original,
        "existing snapshot must never be overwritten"
    );

    let invalid_name = run(&[
        "--no-docker",
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "save",
        "bad name",
    ]);
    assert!(!invalid_name.status.success());
    let stderr = stderr_text(&invalid_name);
    assert!(stderr.contains("invalid snapshot name"), "stderr: {stderr}");

    let traversal = run(&[
        "--no-docker",
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "save",
        "../escape",
    ]);
    assert!(!traversal.status.success());
    assert!(stderr_text(&traversal).contains("invalid snapshot name"));

    let missing = run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "show",
        "absent",
    ]);
    assert!(!missing.status.success());
    let stderr = stderr_text(&missing);
    assert!(stderr.contains("was not found"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));

    let corrupt_path = dir.path().join("corrupt.json");
    fs::write(&corrupt_path, "{ this is not a snapshot").unwrap();
    let listed = assert_success(&run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "list",
    ]));
    assert!(listed.contains("INVALID"));
    assert!(listed.contains("PROBLEMS"));
    assert!(listed.contains("corrupt"));
    assert!(listed.contains("Invalid files   : 1"));

    let corrupt_show = run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "snapshot",
        "show",
        "corrupt",
    ]);
    assert!(!corrupt_show.status.success());
    let stderr = stderr_text(&corrupt_show);
    assert!(stderr.contains("invalid snapshot JSON"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));

    let corrupt_diff = run(&[
        "--no-color",
        "--snapshot-dir",
        &dir_text,
        "diff",
        "baseline",
        "corrupt",
    ]);
    assert!(!corrupt_diff.status.success());
    assert!(stderr_text(&corrupt_diff).contains("invalid snapshot JSON"));
}
