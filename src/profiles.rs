use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::cli::ProtocolFilter;
use crate::error::AppError;
use crate::model::PortRange;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub description: String,
    pub ports: Vec<PortRange>,
    pub protocol: Option<ProtocolFilter>,
    pub detailed: Option<bool>,
    pub builtin: bool,
}

impl Profile {
    pub fn protocol_filter(&self) -> ProtocolFilter {
        self.protocol.unwrap_or(ProtocolFilter::Both)
    }

    pub fn is_detailed(&self) -> bool {
        self.detailed.unwrap_or(false)
    }

    pub fn contains_port(&self, port: u16) -> bool {
        self.ports.iter().any(|range| range.contains(port))
    }

    pub fn matches_protocol(&self, protocol: crate::model::Protocol) -> bool {
        self.protocol_filter().matches(protocol)
    }

    pub fn ports_compact(&self) -> String {
        self.ports
            .iter()
            .map(|range| range.compact())
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn merged_ranges(&self) -> Vec<PortRange> {
        merge_ranges(&self.ports)
    }
}

pub fn merge_ranges(ranges: &[PortRange]) -> Vec<PortRange> {
    let mut sorted: Vec<PortRange> = ranges.to_vec();
    sorted.sort();
    let mut merged: Vec<PortRange> = Vec::new();
    for range in sorted {
        if let Some(last) = merged.last_mut() {
            if range.start as u32 <= last.end as u32 + 1 {
                if range.end > last.end {
                    last.end = range.end;
                }
                continue;
            }
        }
        merged.push(range);
    }
    merged
}

#[derive(Debug, Clone)]
pub struct ProfileSet {
    pub profiles: BTreeMap<String, Profile>,
    pub config_path: Option<PathBuf>,
    pub config_exists: bool,
}

impl ProfileSet {
    pub fn get(&self, name: &str) -> Option<&Profile> {
        self.profiles.get(name)
    }

    pub fn names(&self) -> Vec<&str> {
        self.profiles.keys().map(String::as_str).collect()
    }

    pub fn missing_profile_error(&self, name: &str) -> AppError {
        AppError::message(format!(
            "profile '{name}' was not found; available profiles: {}",
            self.names().join(", ")
        ))
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    profiles: BTreeMap<String, RawProfile>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    ports: Option<Vec<RawPort>>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    detailed: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawPort {
    Number(i64),
    Text(String),
}

pub fn validate_profile_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("profile name cannot be empty".to_string());
    }
    if name.len() > 64 {
        return Err(format!(
            "profile name '{name}' is too long (maximum 64 characters)"
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or('\0');
    if !first.is_ascii_alphanumeric() {
        return Err(format!(
            "invalid profile name '{name}': use letters, digits, '.', '_' or '-', starting with a letter or digit"
        ));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(format!(
            "invalid profile name '{name}': use letters, digits, '.', '_' or '-' only"
        ));
    }
    Ok(())
}

pub fn default_config_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .filter(|value| !value.is_empty())
        .map(|base| PathBuf::from(base).join("PortScope").join("config.toml"))
}

pub fn config_path(override_path: Option<&Path>) -> Option<PathBuf> {
    match override_path {
        Some(path) => Some(path.to_path_buf()),
        None => default_config_path(),
    }
}

pub fn load_profiles(override_path: Option<&Path>) -> Result<ProfileSet, AppError> {
    let mut profiles: BTreeMap<String, Profile> = builtin_profiles()
        .into_iter()
        .map(|profile| (profile.name.clone(), profile))
        .collect();
    let path = config_path(override_path);
    let Some(path) = path else {
        return Ok(ProfileSet {
            profiles,
            config_path: None,
            config_exists: false,
        });
    };
    if !path.exists() {
        if override_path.is_some() {
            return Err(AppError::message(format!(
                "config file {} does not exist",
                path.display()
            )));
        }
        return Ok(ProfileSet {
            profiles,
            config_path: Some(path),
            config_exists: false,
        });
    }
    if path.is_dir() {
        return Err(AppError::message(format!(
            "config path {} is a directory; expected a TOML file",
            path.display()
        )));
    }
    let text = fs::read_to_string(&path).map_err(|error| {
        AppError::io(
            format!("failed to read config file {}", path.display()),
            error,
        )
    })?;
    let raw: RawConfig = toml::from_str(&text).map_err(|error| {
        AppError::message(format!(
            "failed to parse config file {}: {error}",
            path.display()
        ))
    })?;
    for (name, raw_profile) in raw.profiles {
        let profile = build_profile(&path, &name, raw_profile)?;
        profiles.insert(name, profile);
    }
    Ok(ProfileSet {
        profiles,
        config_path: Some(path),
        config_exists: true,
    })
}

fn build_profile(path: &Path, name: &str, raw: RawProfile) -> Result<Profile, AppError> {
    let context = |message: String| {
        AppError::message(format!(
            "invalid profile '{name}' in {}: {message}",
            path.display()
        ))
    };
    validate_profile_name(name).map_err(context)?;
    let description = raw
        .description
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_default();
    let raw_ports = raw.ports.unwrap_or_default();
    if raw_ports.is_empty() {
        return Err(context(
            "ports must contain at least one port or range (for example [3000, \"8000-8080\"])"
                .to_string(),
        ));
    }
    let mut ports = Vec::with_capacity(raw_ports.len());
    for raw_port in raw_ports {
        let range = match raw_port {
            RawPort::Number(number) => {
                if !(1..=65535).contains(&number) {
                    return Err(context(format!(
                        "port {number} is out of range; ports must be between 1 and 65535"
                    )));
                }
                PortRange {
                    start: number as u16,
                    end: number as u16,
                }
            }
            RawPort::Text(text) => PortRange::parse(&text).map_err(context)?,
        };
        ports.push(range);
    }
    let protocol = match raw.protocol {
        None => None,
        Some(token) => Some(parse_profile_protocol(&token).map_err(context)?),
    };
    Ok(Profile {
        name: name.to_string(),
        description,
        ports,
        protocol,
        detailed: raw.detailed,
        builtin: false,
    })
}

fn parse_profile_protocol(token: &str) -> Result<ProtocolFilter, String> {
    match token.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(ProtocolFilter::Tcp),
        "udp" => Ok(ProtocolFilter::Udp),
        "both" | "all" => Ok(ProtocolFilter::Both),
        other => Err(format!(
            "invalid protocol '{other}' (expected tcp, udp, or both)"
        )),
    }
}

fn builtin(
    name: &str,
    description: &str,
    ports: &[(u16, u16)],
    protocol: ProtocolFilter,
) -> Profile {
    Profile {
        name: name.to_string(),
        description: description.to_string(),
        ports: ports
            .iter()
            .map(|&(start, end)| PortRange { start, end })
            .collect(),
        protocol: Some(protocol),
        detailed: Some(false),
        builtin: true,
    }
}

pub fn builtin_profiles() -> Vec<Profile> {
    vec![
        builtin(
            "development",
            "Common local development servers and web tooling ports",
            &[
                (3000, 3000),
                (3001, 3001),
                (4200, 4200),
                (5000, 5000),
                (5173, 5173),
                (8000, 8001),
                (8080, 8081),
                (8443, 8443),
                (9000, 9000),
            ],
            ProtocolFilter::Tcp,
        ),
        builtin(
            "databases",
            "Common database, cache, and search service ports",
            &[
                (1433, 1433),
                (1521, 1521),
                (3306, 3306),
                (5432, 5433),
                (6379, 6380),
                (8086, 8086),
                (9042, 9042),
                (9200, 9200),
                (9300, 9300),
                (11211, 11211),
                (27017, 27018),
            ],
            ProtocolFilter::Tcp,
        ),
        builtin(
            "docker",
            "Docker daemon endpoints and common container-published ports",
            &[
                (2375, 2376),
                (3000, 3000),
                (5000, 5000),
                (5432, 5432),
                (6379, 6379),
                (8000, 8000),
                (8080, 8080),
                (8443, 8443),
                (27017, 27017),
            ],
            ProtocolFilter::Both,
        ),
        builtin(
            "backend",
            "Typical backend API, worker, and application server ports",
            &[
                (3000, 3000),
                (4000, 4000),
                (5000, 5001),
                (8000, 8000),
                (8008, 8008),
                (8080, 8081),
                (8088, 8088),
                (8443, 8443),
                (9000, 9000),
                (9090, 9090),
            ],
            ProtocolFilter::Tcp,
        ),
        builtin(
            "frontend",
            "Typical frontend dev server, bundler, and preview ports",
            &[
                (3000, 3001),
                (4200, 4200),
                (5173, 5174),
                (5500, 5500),
                (8080, 8081),
                (19006, 19006),
            ],
            ProtocolFilter::Tcp,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::unique_temp_dir;

    fn write_config(dir: &Path, text: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join("config.toml");
        fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn builtin_profiles_cover_documented_names_and_valid_ports() {
        let names: Vec<String> = builtin_profiles()
            .into_iter()
            .map(|profile| profile.name)
            .collect();
        for expected in ["development", "databases", "docker", "backend", "frontend"] {
            assert!(names.iter().any(|name| name == expected));
        }
        let dev = builtin_profiles()
            .into_iter()
            .find(|profile| profile.name == "development")
            .unwrap();
        assert!(dev.contains_port(3000));
        assert!(dev.contains_port(8443));
        assert!(!dev.contains_port(22));
        assert_eq!(dev.protocol_filter(), ProtocolFilter::Tcp);
        let docker = builtin_profiles()
            .into_iter()
            .find(|profile| profile.name == "docker")
            .unwrap();
        assert_eq!(docker.protocol_filter(), ProtocolFilter::Both);
    }

    #[test]
    fn missing_default_config_is_okay_but_missing_override_is_an_error() {
        let dir = unique_temp_dir("profile-missing");
        let missing = dir.join("absent.toml");
        let set = load_profiles(Some(&missing)).unwrap_err();
        assert!(set.to_string().contains("does not exist"));
    }

    #[test]
    fn parses_custom_profiles_and_overrides_builtin_in_memory() {
        let dir = unique_temp_dir("profile-parse");
        let path = write_config(
            &dir,
            r#"
[profiles.development]
description = "Custom dev ports"
ports = [3100, "5173-5175", 8080]
protocol = "both"
detailed = true

[profiles.api]
description = "API stack"
ports = ["9000-9010"]
"#,
        );
        let set = load_profiles(Some(&path)).unwrap();
        assert!(set.config_exists);
        let dev = set.get("development").unwrap();
        assert!(!dev.builtin);
        assert_eq!(dev.description, "Custom dev ports");
        assert_eq!(dev.ports.len(), 3);
        assert!(dev.contains_port(5174));
        assert_eq!(dev.protocol_filter(), ProtocolFilter::Both);
        assert!(dev.is_detailed());
        let api = set.get("api").unwrap();
        assert_eq!(api.description, "API stack");
        assert_eq!(api.protocol_filter(), ProtocolFilter::Both);
        assert!(!api.is_detailed());
        assert!(set.get("databases").is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_malformed_config_with_file_path_and_clear_error() {
        let dir = unique_temp_dir("profile-malformed");
        let path = write_config(&dir, "[profiles.dev]\nports = \"not-a-list\"\n");
        let error = load_profiles(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("failed to parse config file"));
        assert!(error.contains("config.toml"));

        let path = write_config(&dir, "profiles = 42\n");
        let error = load_profiles(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("failed to parse config file"));

        let path = write_config(&dir, "[profiles.dev]\nports = [70000]\n");
        let error = load_profiles(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("invalid profile 'dev'"));
        assert!(error.contains("out of range"));

        let path = write_config(&dir, "[profiles.dev]\nports = []\n");
        let error = load_profiles(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("at least one port"));

        let path = write_config(
            &dir,
            "[profiles.dev]\nports = [3000]\nprotocol = \"sctp\"\n",
        );
        let error = load_profiles(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("invalid protocol 'sctp'"));

        let path = write_config(&dir, "[profiles.dev]\nports = [3000]\nextra = true\n");
        let error = load_profiles(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("failed to parse config file"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_profile_names_and_ranges() {
        assert!(validate_profile_name("my-profile_1.0").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../x").is_err());
        assert!(validate_profile_name("bad name").is_err());
        assert!(validate_profile_name("list").is_ok());

        let dir = unique_temp_dir("profile-range");
        let path = write_config(&dir, "[profiles.dev]\nports = [\"9000-8000\"]\n");
        let error = load_profiles(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("invalid profile 'dev'"));

        let path = write_config(&dir, "[profiles.dev]\nports = [0]\n");
        assert!(load_profiles(Some(&path)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merges_ranges_for_display_and_matching() {
        let ranges = vec![
            PortRange {
                start: 8000,
                end: 8005,
            },
            PortRange {
                start: 3000,
                end: 3001,
            },
            PortRange {
                start: 8006,
                end: 8010,
            },
            PortRange {
                start: 3000,
                end: 3001,
            },
            PortRange {
                start: 8003,
                end: 8004,
            },
        ];
        let merged = merge_ranges(&ranges);
        assert_eq!(
            merged,
            vec![
                PortRange {
                    start: 3000,
                    end: 3001
                },
                PortRange {
                    start: 8000,
                    end: 8010
                },
            ]
        );
        let profile = Profile {
            name: "x".to_string(),
            description: String::new(),
            ports: ranges,
            protocol: None,
            detailed: None,
            builtin: false,
        };
        assert!(profile.contains_port(8007));
        assert_eq!(profile.protocol_filter(), ProtocolFilter::Both);
    }
}
