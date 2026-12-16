use serde::{Deserialize, Serialize};

use crate::cli::{DetailLevel, ProtocolFilter};
use crate::error::AppError;
use crate::model::{
    AddressFamily, DockerContainer, DockerMapping, DockerSnapshot, DockerStatus, ExcludedPortRange,
    ExcludedPorts, ExcludedQueryError, FreePortsReport, NetworkInterface, PortEntry, PortRange,
    Protocol, ScanResult, interface_for_ip, interface_scope,
};
use crate::scanner;

pub const SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortScopeDocument {
    pub schema_version: String,
    pub document_type: String,
    pub generated_at: String,
    #[serde(default)]
    pub snapshot_name: Option<String>,
    pub system: SystemDocument,
    pub filters: FilterDocument,
    pub docker: DockerDocument,
    pub ports: Vec<PortDocument>,
    #[serde(default)]
    pub free_ranges: Vec<FreeRangeDocument>,
    #[serde(default)]
    pub excluded_port_ranges: Vec<ExcludedRangeDocument>,
    #[serde(default)]
    pub excluded_query_errors: Vec<ExcludedErrorDocument>,
    #[serde(default)]
    pub network_interfaces: Vec<InterfaceDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemDocument {
    pub hostname: String,
    pub operating_system: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FilterDocument {
    pub scope: String,
    pub protocol: String,
    pub detail: String,
    pub all_states: bool,
    #[serde(default)]
    pub requested_range: Option<PortRangeDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortRangeDocument {
    pub start: u16,
    pub end: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerDocument {
    pub status: String,
    pub context: Option<String>,
    pub warning: Option<String>,
    pub metadata_enriched: bool,
    pub inspect_succeeded: bool,
    #[serde(default)]
    pub containers: Vec<ContainerDocument>,
    #[serde(default)]
    pub mappings: Vec<DockerMappingDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerDocument {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: Option<String>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    pub compose_working_dir: Option<String>,
    #[serde(default)]
    pub networks: Vec<ContainerNetworkDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerNetworkDocument {
    pub network: String,
    pub ip_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerMappingDocument {
    pub context: Option<String>,
    pub container_name: String,
    pub container_id: String,
    pub image: String,
    pub container_status: Option<String>,
    pub container_ip: Option<String>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    pub compose_working_dir: Option<String>,
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessDocument {
    pub pid: u32,
    pub name: Option<String>,
    pub executable_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortDocument {
    pub protocol: String,
    pub address_family: String,
    pub local_address: String,
    pub local_scope_id: u32,
    pub local_port: u16,
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    pub remote_scope_id: u32,
    pub state: String,
    pub source: String,
    pub interface_scope: String,
    pub interface: Option<String>,
    pub process: Option<ProcessDocument>,
    #[serde(default)]
    pub docker_mappings: Vec<DockerMappingDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FreeRangeDocument {
    pub protocol: String,
    pub start: u16,
    pub end: u16,
    pub port_count: u32,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExcludedRangeDocument {
    pub address_family: String,
    pub protocol: String,
    pub start: u16,
    pub end: u16,
    pub port_count: u32,
    pub administered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExcludedErrorDocument {
    pub address_family: String,
    pub protocol: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InterfaceDocument {
    pub name: String,
    pub alias: String,
    pub index: u32,
    pub status: String,
    pub is_up: bool,
    #[serde(default)]
    pub ipv4_addresses: Vec<String>,
    #[serde(default)]
    pub ipv6_addresses: Vec<String>,
}

pub struct DocumentOptions<'a> {
    pub document_type: &'a str,
    pub snapshot_name: Option<&'a str>,
    pub scope: &'a str,
    pub protocol: ProtocolFilter,
    pub detail: DetailLevel,
    pub all_states: bool,
    pub requested_range: Option<PortRange>,
    pub entries: &'a [&'a PortEntry],
    pub free_ranges: Option<&'a FreePortsReport>,
    pub excluded: &'a ExcludedPorts,
}

pub fn protocol_token(filter: ProtocolFilter) -> &'static str {
    match filter {
        ProtocolFilter::Tcp => "tcp",
        ProtocolFilter::Udp => "udp",
        ProtocolFilter::Both => "both",
    }
}

pub fn build_document(scan: &ScanResult, options: &DocumentOptions<'_>) -> PortScopeDocument {
    let mut ports: Vec<PortDocument> = options
        .entries
        .iter()
        .map(|entry| port_document(entry, &scan.interfaces))
        .collect();
    ports.sort_by(|left, right| {
        left.protocol
            .cmp(&right.protocol)
            .then(left.local_port.cmp(&right.local_port))
            .then(left.local_address.cmp(&right.local_address))
            .then(left.state.cmp(&right.state))
            .then(left.source.cmp(&right.source))
    });

    let mut excluded_ranges: Vec<ExcludedRangeDocument> = options
        .excluded
        .ranges
        .iter()
        .map(excluded_document)
        .collect();
    excluded_ranges.sort_by(|left, right| {
        left.address_family
            .cmp(&right.address_family)
            .then(left.protocol.cmp(&right.protocol))
            .then(left.start.cmp(&right.start))
            .then(left.end.cmp(&right.end))
            .then(left.administered.cmp(&right.administered))
    });
    let excluded_errors: Vec<ExcludedErrorDocument> = options
        .excluded
        .errors
        .iter()
        .map(excluded_error_document)
        .collect();

    let mut free_ranges = Vec::new();
    if let Some(report) = options.free_ranges {
        for section in &report.sections {
            for range in &section.ranges {
                free_ranges.push(FreeRangeDocument {
                    protocol: section.protocol.lower().to_string(),
                    start: range.start,
                    end: range.end,
                    port_count: range.port_count(),
                    status: "not_currently_bound".to_string(),
                });
            }
        }
    }

    PortScopeDocument {
        schema_version: SCHEMA_VERSION.to_string(),
        document_type: options.document_type.to_string(),
        generated_at: scan.system.timestamp_utc(),
        snapshot_name: options.snapshot_name.map(str::to_string),
        system: SystemDocument {
            hostname: scan.system.hostname.clone(),
            operating_system: scan.system.operating_system.clone(),
        },
        filters: FilterDocument {
            scope: options.scope.to_string(),
            protocol: protocol_token(options.protocol).to_string(),
            detail: options.detail.as_str().to_string(),
            all_states: options.all_states,
            requested_range: options.requested_range.map(|range| PortRangeDocument {
                start: range.start,
                end: range.end,
            }),
        },
        docker: docker_document(&scan.docker),
        ports,
        free_ranges,
        excluded_port_ranges: excluded_ranges,
        excluded_query_errors: excluded_errors,
        network_interfaces: scan.interfaces.iter().map(interface_document).collect(),
    }
}

pub fn build_snapshot_document(
    scan: &ScanResult,
    snapshot_name: &str,
    excluded: &ExcludedPorts,
) -> PortScopeDocument {
    let entries = scanner::filter_occupied(scan, ProtocolFilter::Both, false);
    build_document(
        scan,
        &DocumentOptions {
            document_type: "snapshot",
            snapshot_name: Some(snapshot_name),
            scope: "snapshot",
            protocol: ProtocolFilter::Both,
            detail: DetailLevel::Detailed,
            all_states: false,
            requested_range: None,
            entries: &entries,
            free_ranges: None,
            excluded,
        },
    )
}

pub fn docker_document(docker: &DockerSnapshot) -> DockerDocument {
    DockerDocument {
        status: match docker.status {
            DockerStatus::Running => "running",
            DockerStatus::Unavailable => "unavailable",
            DockerStatus::Disabled => "disabled",
        }
        .to_string(),
        context: docker.context.clone(),
        warning: docker.warning.clone(),
        metadata_enriched: docker.metadata_enriched,
        inspect_succeeded: docker.inspect_succeeded,
        containers: docker.containers.iter().map(container_document).collect(),
        mappings: docker
            .mappings
            .iter()
            .map(docker_mapping_document)
            .collect(),
    }
}

pub fn container_document(container: &DockerContainer) -> ContainerDocument {
    ContainerDocument {
        id: container.id.clone(),
        name: container.name.clone(),
        image: container.image.clone(),
        status: container.status.clone(),
        compose_project: container.compose_project.clone(),
        compose_service: container.compose_service.clone(),
        compose_working_dir: container.compose_working_dir.clone(),
        networks: container
            .networks
            .iter()
            .map(|network| ContainerNetworkDocument {
                network: network.network.clone(),
                ip_address: network.ip_address.map(|ip| ip.to_string()),
            })
            .collect(),
    }
}

pub fn docker_mapping_document(mapping: &DockerMapping) -> DockerMappingDocument {
    DockerMappingDocument {
        context: mapping.context.clone(),
        container_name: mapping.container_name.clone(),
        container_id: mapping.container_id.clone(),
        image: mapping.image.clone(),
        container_status: mapping.container_status.clone(),
        container_ip: mapping.container_ip.map(|ip| ip.to_string()),
        compose_project: mapping.compose_project.clone(),
        compose_service: mapping.compose_service.clone(),
        compose_working_dir: mapping.compose_working_dir.clone(),
        host_ip: mapping.host_ip.to_string(),
        host_port: mapping.host_port,
        container_port: mapping.container_port,
        protocol: mapping.protocol.lower().to_string(),
    }
}

pub fn port_document(entry: &PortEntry, interfaces: &[NetworkInterface]) -> PortDocument {
    PortDocument {
        protocol: entry.protocol.lower().to_string(),
        address_family: entry.address_family.lower().to_string(),
        local_address: entry.local_ip.to_string(),
        local_scope_id: entry.local_scope_id,
        local_port: entry.local_port,
        remote_address: entry.remote_ip.map(|ip| ip.to_string()),
        remote_port: entry.remote_port,
        remote_scope_id: entry.remote_scope_id,
        state: entry.state.label().into_owned(),
        source: entry.source.as_str().to_string(),
        interface_scope: interface_scope(interfaces, entry.local_ip).to_string(),
        interface: interface_for_ip(interfaces, entry.local_ip)
            .filter(|_| !entry.local_ip.is_unspecified())
            .map(|interface| interface.display_name().to_string()),
        process: entry.pid.map(|pid| ProcessDocument {
            pid,
            name: entry.process_name.clone(),
            executable_path: entry.executable_path.clone(),
        }),
        docker_mappings: entry
            .docker_mappings
            .iter()
            .map(docker_mapping_document)
            .collect(),
    }
}

fn excluded_document(range: &ExcludedPortRange) -> ExcludedRangeDocument {
    ExcludedRangeDocument {
        address_family: range.family.lower().to_string(),
        protocol: range.protocol.lower().to_string(),
        start: range.start,
        end: range.end,
        port_count: range.end as u32 - range.start as u32 + 1,
        administered: range.administered,
    }
}

fn excluded_error_document(error: &ExcludedQueryError) -> ExcludedErrorDocument {
    ExcludedErrorDocument {
        address_family: error.family.lower().to_string(),
        protocol: error.protocol.lower().to_string(),
        message: error.message.clone(),
    }
}

fn interface_document(interface: &NetworkInterface) -> InterfaceDocument {
    InterfaceDocument {
        name: interface.name.clone(),
        alias: interface.alias.clone(),
        index: interface.index,
        status: interface.status.clone(),
        is_up: interface.is_up(),
        ipv4_addresses: interface
            .ipv4_addresses
            .iter()
            .map(|ip| ip.to_string())
            .collect(),
        ipv6_addresses: interface
            .ipv6_addresses
            .iter()
            .map(|ip| ip.to_string())
            .collect(),
    }
}

pub fn to_json_pretty(document: &PortScopeDocument) -> Result<String, AppError> {
    let mut text = serde_json::to_string_pretty(document).map_err(|error| {
        AppError::message(format!("failed to serialize JSON document: {error}"))
    })?;
    text.push('\n');
    Ok(text)
}

pub fn from_json(text: &str) -> Result<PortScopeDocument, String> {
    let document: PortScopeDocument =
        serde_json::from_str(text).map_err(|error| format!("invalid snapshot JSON: {error}"))?;
    validate_document(&document)?;
    Ok(document)
}

pub fn validate_document(document: &PortScopeDocument) -> Result<(), String> {
    if document.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version '{}' (expected {})",
            document.schema_version, SCHEMA_VERSION
        ));
    }
    if document.document_type != "snapshot" {
        return Err(format!(
            "expected a snapshot document, found document_type '{}'",
            document.document_type
        ));
    }
    if document.generated_at.trim().is_empty() {
        return Err("snapshot is missing generated_at".to_string());
    }
    Ok(())
}

pub fn protocol_from_token(token: &str) -> Option<Protocol> {
    Protocol::from_token(token)
}

pub fn family_from_token(token: &str) -> Option<AddressFamily> {
    AddressFamily::from_token(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AddressFamily, DockerMapping, DockerNetworkEndpoint, EntrySource, PortEntry, ProcessInfo,
        SocketState, SystemInfo,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn test_scan() -> ScanResult {
        let mapping = DockerMapping {
            context: Some("desktop-linux".to_string()),
            container_name: "web".to_string(),
            container_id: "cccc3333dddd4444eeee5555ffff6666".to_string(),
            image: "nginx:latest".to_string(),
            container_status: Some("Up 5 minutes".to_string()),
            container_ip: Some(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4))),
            compose_project: Some("shop".to_string()),
            compose_service: Some("frontend".to_string()),
            compose_working_dir: Some("/srv/shop".to_string()),
            host_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            host_port: 8080,
            container_port: 80,
            protocol: Protocol::Tcp,
        };
        let entry = PortEntry {
            protocol: Protocol::Tcp,
            address_family: AddressFamily::Ipv4,
            local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_scope_id: 0,
            local_port: 8080,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state: SocketState::Listening,
            pid: Some(4242),
            process_name: Some("server.exe".to_string()),
            executable_path: Some(r"C:\server\server.exe".to_string()),
            docker_mappings: vec![mapping.clone()],
            source: EntrySource::Windows,
        };
        let container = DockerContainer {
            id: mapping.container_id.clone(),
            name: "web".to_string(),
            image: "nginx:latest".to_string(),
            status: Some("Up 5 minutes".to_string()),
            compose_project: Some("shop".to_string()),
            compose_service: Some("frontend".to_string()),
            compose_working_dir: Some("/srv/shop".to_string()),
            networks: vec![DockerNetworkEndpoint {
                network: "shop_default".to_string(),
                ip_address: Some(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4))),
            }],
        };
        ScanResult {
            system: SystemInfo {
                hostname: "TEST-PC".to_string(),
                operating_system: "Windows 11 Test".to_string(),
                generated_at: "2026-12-16T12:00:00+02:00".to_string(),
                generated_at_display: "2026-12-16 12:00:00 +02:00".to_string(),
                file_stamp: "20261216-120000".to_string(),
            },
            docker: DockerSnapshot::running_with_metadata(
                Some("desktop-linux".to_string()),
                vec![mapping],
                vec![container],
                true,
                true,
                None,
            ),
            entries: vec![entry],
            interfaces: vec![NetworkInterface {
                name: "Ethernet".to_string(),
                alias: "Intel(R) Ethernet".to_string(),
                index: 5,
                status: "up".to_string(),
                ipv4_addresses: vec![Ipv4Addr::new(192, 168, 1, 20)],
                ipv6_addresses: vec!["fe80::1".parse::<Ipv6Addr>().unwrap()],
            }],
        }
    }

    fn build_test_document() -> PortScopeDocument {
        let scan = test_scan();
        let entries = scanner::filter_occupied(&scan, ProtocolFilter::Both, false);
        let excluded = ExcludedPorts {
            ranges: vec![ExcludedPortRange {
                family: AddressFamily::Ipv4,
                protocol: Protocol::Tcp,
                start: 50000,
                end: 50059,
                administered: true,
            }],
            errors: vec![],
        };
        build_document(
            &scan,
            &DocumentOptions {
                document_type: "export",
                snapshot_name: None,
                scope: "occupied",
                protocol: ProtocolFilter::Both,
                detail: DetailLevel::Detailed,
                all_states: false,
                requested_range: None,
                entries: &entries,
                free_ranges: None,
                excluded: &excluded,
            },
        )
    }

    #[test]
    fn document_has_stable_versioned_schema_and_expected_fields() {
        let document = build_test_document();
        assert_eq!(document.schema_version, "1.0");
        assert_eq!(document.document_type, "export");
        assert_eq!(document.generated_at, "2026-12-16T10:00:00Z");
        assert_eq!(document.system.hostname, "TEST-PC");
        assert_eq!(document.ports.len(), 1);
        let port = &document.ports[0];
        assert_eq!(port.protocol, "tcp");
        assert_eq!(port.address_family, "ipv4");
        assert_eq!(port.local_address, "0.0.0.0");
        assert_eq!(port.interface_scope, "wildcard");
        assert_eq!(port.interface, None);
        assert_eq!(port.process.as_ref().unwrap().pid, 4242);
        assert_eq!(
            port.docker_mappings[0].compose_project.as_deref(),
            Some("shop")
        );
        assert_eq!(port.docker_mappings[0].protocol, "tcp");
        assert_eq!(document.docker.status, "running");
        assert_eq!(document.docker.containers.len(), 1);
        assert_eq!(document.network_interfaces.len(), 1);
        assert!(document.network_interfaces[0].is_up);
        assert_eq!(document.excluded_port_ranges.len(), 1);
        assert_eq!(document.excluded_port_ranges[0].address_family, "ipv4");
    }

    #[test]
    fn json_round_trip_is_valid_utf8_without_ansi() {
        let document = build_test_document();
        let json = to_json_pretty(&document).unwrap();
        assert!(json.ends_with('\n'));
        assert!(!json.contains('\x1b'));
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["schema_version"], "1.0");
        assert!(value["ports"].is_array());
        assert!(value["docker"].is_object());
        assert!(value["ports"][0]["remote_address"].is_null());
        assert!(value["ports"][0]["interface"].is_null());
        let parsed: PortScopeDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, document);
    }

    #[test]
    fn snapshot_document_uses_occupied_default_entries_and_validates() {
        let scan = test_scan();
        let excluded = ExcludedPorts::empty();
        let document = build_snapshot_document(&scan, "baseline", &excluded);
        assert_eq!(document.document_type, "snapshot");
        assert_eq!(document.snapshot_name.as_deref(), Some("baseline"));
        assert_eq!(document.filters.scope, "snapshot");
        assert!(!document.filters.all_states);
        assert_eq!(document.ports.len(), 1);
        let json = to_json_pretty(&document).unwrap();
        let loaded = from_json(&json).unwrap();
        assert_eq!(loaded, document);

        let mut export_doc = document.clone();
        export_doc.document_type = "export".to_string();
        assert!(validate_document(&export_doc).is_err());
        let mut wrong_version = document.clone();
        wrong_version.schema_version = "2.0".to_string();
        assert!(
            validate_document(&wrong_version)
                .unwrap_err()
                .contains("schema_version")
        );
    }

    #[test]
    fn interface_matching_helpers_distinguish_loopback_wildcard_and_lan() {
        let interfaces = test_scan().interfaces;
        assert_eq!(
            interface_scope(&interfaces, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            "wildcard"
        );
        assert_eq!(
            interface_scope(&interfaces, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
            "interface"
        );
        assert_eq!(
            interface_for_ip(&interfaces, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)))
                .unwrap()
                .display_name(),
            "Ethernet"
        );
        assert_eq!(
            interface_scope(&interfaces, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "loopback"
        );
    }

    #[test]
    fn free_ranges_are_serialized_with_protocol() {
        let scan = test_scan();
        let report = FreePortsReport {
            requested_range: PortRange {
                start: 8080,
                end: 8082,
            },
            sections: vec![crate::model::FreeSection {
                protocol: Protocol::Udp,
                ranges: vec![PortRange {
                    start: 8080,
                    end: 8082,
                }],
                free_port_count: 3,
            }],
        };
        let excluded = ExcludedPorts::empty();
        let document = build_document(
            &scan,
            &DocumentOptions {
                document_type: "export",
                snapshot_name: None,
                scope: "free",
                protocol: ProtocolFilter::Udp,
                detail: DetailLevel::Minimal,
                all_states: false,
                requested_range: Some(report.requested_range),
                entries: &[],
                free_ranges: Some(&report),
                excluded: &excluded,
            },
        );
        assert!(document.ports.is_empty());
        assert_eq!(document.free_ranges.len(), 1);
        assert_eq!(document.free_ranges[0].protocol, "udp");
        assert_eq!(document.free_ranges[0].port_count, 3);
        assert_eq!(
            document.filters.requested_range,
            Some(PortRangeDocument {
                start: 8080,
                end: 8082
            })
        );
    }

    #[test]
    fn process_info_helper_is_compatible_with_model_defaults() {
        let info = ProcessInfo::empty();
        assert_eq!(info.name, None);
        assert_eq!(info.executable_path, None);
    }
}
