use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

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
    assert_eq!(version.trim(), "portscope 1.0.0");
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
    assert!(stdout.contains("PORTSCOPE 1.0.0 - Windows port inspector"));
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
