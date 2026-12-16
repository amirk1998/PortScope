use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::AppError;
use crate::schema::{self, PortScopeDocument};

pub const SNAPSHOT_NAME_MAX_LEN: usize = 64;

pub fn validate_snapshot_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("snapshot name cannot be empty".to_string());
    }
    if name.len() > SNAPSHOT_NAME_MAX_LEN {
        return Err(format!(
            "snapshot name '{name}' is too long (maximum {SNAPSHOT_NAME_MAX_LEN} characters)"
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or('\0');
    if !first.is_ascii_alphanumeric() {
        return Err(format!(
            "invalid snapshot name '{name}': use letters, digits, '.', '_' or '-', starting with a letter or digit"
        ));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(format!(
            "invalid snapshot name '{name}': use letters, digits, '.', '_' or '-' only"
        ));
    }
    let stem = name.split('.').next().unwrap_or(name);
    if is_reserved_windows_name(stem) {
        return Err(format!(
            "invalid snapshot name '{name}': '{stem}' is a reserved Windows device name"
        ));
    }
    Ok(())
}

fn is_reserved_windows_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => return true,
        _ => {}
    }
    let bytes = upper.as_bytes();
    if bytes.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && bytes[3].is_ascii_digit()
        && bytes[3] != b'0'
    {
        return true;
    }
    false
}

pub fn default_snapshot_dir() -> Result<PathBuf, AppError> {
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        if !local_app_data.is_empty() {
            return Ok(PathBuf::from(local_app_data)
                .join("PortScope")
                .join("snapshots"));
        }
    }
    Err(AppError::message(
        "LOCALAPPDATA is not set; specify --snapshot-dir or an explicit snapshot path with --output",
    ))
}

pub fn resolve_snapshot_dir(override_dir: Option<&Path>) -> Result<PathBuf, AppError> {
    match override_dir {
        Some(dir) => Ok(dir.to_path_buf()),
        None => default_snapshot_dir(),
    }
}

pub fn snapshot_file_path(dir: &Path, name: &str) -> Result<PathBuf, AppError> {
    validate_snapshot_name(name).map_err(AppError::message)?;
    Ok(dir.join(format!("{name}.json")))
}

pub fn save_snapshot(
    document: &PortScopeDocument,
    name: &str,
    output: Option<&Path>,
    dir_override: Option<&Path>,
) -> Result<PathBuf, AppError> {
    validate_snapshot_name(name).map_err(AppError::message)?;
    let path = match output {
        Some(output_path) => {
            if output_path.is_dir() {
                output_path.join(format!("{name}.json"))
            } else if output_path
                .file_name()
                .and_then(|value| value.to_str())
                .is_some_and(|value| value.ends_with(".json"))
            {
                output_path.to_path_buf()
            } else {
                output_path.join(format!("{name}.json"))
            }
        }
        None => snapshot_file_path(&resolve_snapshot_dir(dir_override)?, name)?,
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                AppError::io(
                    format!("failed to create snapshot directory {}", parent.display()),
                    error,
                )
            })?;
        }
    }

    let json = schema::to_json_pretty(document)?;
    let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(AppError::message(format!(
                "snapshot '{name}' already exists at {} (snapshots are never overwritten; choose another name or remove the existing file)",
                path.display()
            )));
        }
        Err(error) => {
            return Err(AppError::io(
                format!("failed to create snapshot file {}", path.display()),
                error,
            ));
        }
    };
    if let Err(error) = file.write_all(json.as_bytes()).and_then(|_| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(AppError::io(
            format!("failed to write snapshot file {}", path.display()),
            error,
        ));
    }
    Ok(path)
}

pub fn load_snapshot(path: &Path) -> Result<PortScopeDocument, AppError> {
    let text = fs::read_to_string(path).map_err(|error| {
        AppError::io(format!("failed to read snapshot {}", path.display()), error)
    })?;
    schema::from_json(&text)
        .map_err(|message| AppError::message(format!("{}: {message}", path.display())))
}

/// Resolves either a snapshot name (looked up in the snapshot directory) or an
/// explicit path to a `.json` file.
pub fn resolve_snapshot_reference(
    reference: &str,
    dir_override: Option<&Path>,
) -> Result<PathBuf, AppError> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Err(AppError::message("snapshot name cannot be empty"));
    }
    let looks_like_path = trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.to_ascii_lowercase().ends_with(".json")
        || Path::new(trimmed).is_absolute();
    if looks_like_path {
        let path = PathBuf::from(trimmed);
        if !path.is_file() {
            return Err(AppError::message(format!(
                "snapshot file '{}' does not exist",
                path.display()
            )));
        }
        return Ok(path);
    }
    let dir = resolve_snapshot_dir(dir_override)?;
    let path = snapshot_file_path(&dir, trimmed)?;
    if !path.is_file() {
        return Err(AppError::message(format!(
            "snapshot '{trimmed}' was not found in {} (run 'portscope snapshot list' to see saved snapshots)",
            dir.display()
        )));
    }
    Ok(path)
}

#[derive(Debug, Clone)]
pub struct SnapshotListEntry {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub valid: bool,
    pub summary: Option<SnapshotSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SnapshotSummary {
    pub generated_at: String,
    pub hostname: String,
    pub operating_system: String,
    pub port_count: usize,
    pub docker_status: String,
    pub docker_mapping_count: usize,
    pub excluded_range_count: usize,
    pub interface_count: usize,
}

impl From<&PortScopeDocument> for SnapshotSummary {
    fn from(document: &PortScopeDocument) -> Self {
        Self {
            generated_at: document.generated_at.clone(),
            hostname: document.system.hostname.clone(),
            operating_system: document.system.operating_system.clone(),
            port_count: document.ports.len(),
            docker_status: document.docker.status.clone(),
            docker_mapping_count: document.docker.mappings.len(),
            excluded_range_count: document.excluded_port_ranges.len(),
            interface_count: document.network_interfaces.len(),
        }
    }
}

pub fn list_snapshots(dir_override: Option<&Path>) -> Result<Vec<SnapshotListEntry>, AppError> {
    let dir = resolve_snapshot_dir(dir_override)?;
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(&dir).map_err(|error| {
        AppError::io(
            format!("failed to read snapshot directory {}", dir.display()),
            error,
        )
    })?;
    let mut snapshots = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path
            .extension()
            .and_then(|value| value.to_str())
            .is_none_or(|extension| !extension.eq_ignore_ascii_case("json"))
        {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("<unknown>")
            .to_string();
        let size_bytes = entry.metadata().map(|meta| meta.len()).unwrap_or(0);
        match load_snapshot(&path) {
            Ok(document) => snapshots.push(SnapshotListEntry {
                name,
                path,
                size_bytes,
                valid: true,
                summary: Some(SnapshotSummary::from(&document)),
                error: None,
            }),
            Err(error) => snapshots.push(SnapshotListEntry {
                name,
                path,
                size_bytes,
                valid: false,
                summary: None,
                error: Some(error.to_string()),
            }),
        }
    }
    snapshots.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(snapshots)
}

pub fn snapshot_exists(path: &Path) -> bool {
    path.exists()
}

pub fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("portscope-{label}-{}-{nanos}", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DockerSnapshot, ExcludedPorts, NetworkInterface, ScanResult, SystemInfo};
    use crate::schema::build_snapshot_document;

    fn dummy_document(name: &str) -> PortScopeDocument {
        let scan = ScanResult {
            system: SystemInfo {
                hostname: "TEST-PC".to_string(),
                operating_system: "Windows 11 Test".to_string(),
                generated_at: "2026-12-16T12:00:00+02:00".to_string(),
                generated_at_display: "2026-12-16 12:00:00 +02:00".to_string(),
                file_stamp: "20261216-120000".to_string(),
            },
            docker: DockerSnapshot::disabled(),
            entries: Vec::new(),
            interfaces: Vec::<NetworkInterface>::new(),
        };
        build_snapshot_document(&scan, name, &ExcludedPorts::empty())
    }

    #[test]
    fn validates_snapshot_names() {
        assert!(validate_snapshot_name("before-docker").is_ok());
        assert!(validate_snapshot_name("baseline_1.2").is_ok());
        assert!(validate_snapshot_name("").is_err());
        assert!(validate_snapshot_name("-leading").is_err());
        assert!(validate_snapshot_name("has space").is_err());
        assert!(validate_snapshot_name("../escape").is_err());
        assert!(validate_snapshot_name("a/b").is_err());
        assert!(validate_snapshot_name("a\\b").is_err());
        assert!(validate_snapshot_name(&"x".repeat(65)).is_err());
        assert!(validate_snapshot_name("CON").is_err());
        assert!(validate_snapshot_name("com1.backup").is_err());
        assert!(validate_snapshot_name("console").is_ok());
    }

    #[test]
    fn saves_loads_and_lists_without_overwriting() {
        let dir = unique_temp_dir("snapshot-test");
        let document = dummy_document("baseline");
        let saved = save_snapshot(&document, "baseline", None, Some(&dir)).unwrap();
        assert_eq!(saved, dir.join("baseline.json"));
        let loaded = load_snapshot(&saved).unwrap();
        assert_eq!(loaded, document);

        let second = save_snapshot(&document, "baseline", None, Some(&dir));
        assert!(second.is_err());
        assert!(
            second
                .unwrap_err()
                .to_string()
                .contains("never overwritten")
        );

        let listed = list_snapshots(Some(&dir)).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].valid);
        assert_eq!(listed[0].name, "baseline");
        assert_eq!(listed[0].summary.as_ref().unwrap().hostname, "TEST-PC");

        let other = save_snapshot(&document, "second", None, Some(&dir)).unwrap();
        assert!(other.is_file());
        let listed = list_snapshots(Some(&dir)).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].name, "baseline");
        assert_eq!(listed[1].name, "second");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_output_writes_json_and_respects_existing_files() {
        let dir = unique_temp_dir("snapshot-output");
        let output = dir.join("custom.json");
        let document = dummy_document("custom");
        let saved = save_snapshot(&document, "custom", Some(&output), None).unwrap();
        assert_eq!(saved, output);
        assert!(save_snapshot(&document, "custom", Some(&output), None).is_err());

        let nested_dir = dir.join("subdir");
        fs::create_dir_all(&nested_dir).unwrap();
        let saved = save_snapshot(&document, "inside", Some(&nested_dir), None).unwrap();
        assert_eq!(saved, nested_dir.join("inside.json"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_and_missing_snapshots_produce_clear_errors() {
        let dir = unique_temp_dir("snapshot-corrupt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("broken.json"), "{not valid json").unwrap();
        let listed = list_snapshots(Some(&dir)).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].valid);
        assert!(
            listed[0]
                .error
                .as_ref()
                .unwrap()
                .contains("invalid snapshot JSON")
        );

        let missing = resolve_snapshot_reference("nope", Some(&dir)).unwrap_err();
        assert!(missing.to_string().contains("was not found"));
        let missing_file = resolve_snapshot_reference("missing.json", Some(&dir)).unwrap_err();
        assert!(missing_file.to_string().contains("does not exist"));

        fs::write(
            dir.join("wrong.json"),
            r#"{"schema_version":"1.0","document_type":"export"}"#,
        )
        .unwrap();
        assert!(load_snapshot(&dir.join("wrong.json")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_returns_empty_when_directory_does_not_exist() {
        let dir = unique_temp_dir("snapshot-absent");
        let listed = list_snapshots(Some(&dir)).unwrap();
        assert!(listed.is_empty());
    }
}
