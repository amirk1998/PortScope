use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::schema::{
    DockerMappingDocument, PortDocument, PortRangeDocument, PortScopeDocument, ProcessDocument,
    SCHEMA_VERSION,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EndpointKey {
    pub protocol: String,
    pub address_family: String,
    pub local_address: String,
    pub local_port: u16,
}

impl EndpointKey {
    pub fn from_port(port: &PortDocument) -> Self {
        Self {
            protocol: port.protocol.clone(),
            address_family: port.address_family.clone(),
            local_address: port.local_address.clone(),
            local_port: port.local_port,
        }
    }

    pub fn display_endpoint(&self) -> String {
        let local = self
            .local_address
            .parse::<std::net::IpAddr>()
            .map(|ip| crate::model::format_endpoint(ip, self.local_port, 0))
            .unwrap_or_else(|_| format!("{}:{}", self.local_address, self.local_port));
        format!(
            "{} {} ({})",
            self.protocol.to_ascii_uppercase(),
            local,
            self.address_family.to_ascii_uppercase()
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffAttributeChange {
    pub attribute: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointRecord {
    pub protocol: String,
    pub address_family: String,
    pub local_address: String,
    pub local_port: u16,
    pub states: Vec<String>,
    pub sources: Vec<String>,
    pub processes: Vec<ProcessDocument>,
    pub docker_mappings: Vec<DockerMappingDocument>,
}

impl EndpointRecord {
    pub fn key(&self) -> EndpointKey {
        EndpointKey {
            protocol: self.protocol.clone(),
            address_family: self.address_family.clone(),
            local_address: self.local_address.clone(),
            local_port: self.local_port,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointChange {
    pub endpoint: EndpointKey,
    pub changes: Vec<DiffAttributeChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffSnapshotMeta {
    pub snapshot_name: Option<String>,
    pub generated_at: String,
    pub hostname: String,
    pub operating_system: String,
    pub scope: String,
    pub protocol: String,
    pub detail: String,
    pub all_states: bool,
    pub requested_range: Option<PortRangeDocument>,
    pub docker_status: String,
    pub docker_context: Option<String>,
}

impl DiffSnapshotMeta {
    pub fn from_document(document: &PortScopeDocument) -> Self {
        Self {
            snapshot_name: document.snapshot_name.clone(),
            generated_at: document.generated_at.clone(),
            hostname: document.system.hostname.clone(),
            operating_system: document.system.operating_system.clone(),
            scope: document.filters.scope.clone(),
            protocol: document.filters.protocol.clone(),
            detail: document.filters.detail.clone(),
            all_states: document.filters.all_states,
            requested_range: document.filters.requested_range.clone(),
            docker_status: document.docker.status.clone(),
            docker_context: document.docker.context.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DiffSummary {
    pub newly_occupied: usize,
    pub released: usize,
    pub changed: usize,
    pub excluded_added: usize,
    pub excluded_removed: usize,
    pub warnings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffResult {
    pub schema_version: String,
    pub document_type: String,
    pub before: DiffSnapshotMeta,
    pub after: DiffSnapshotMeta,
    pub compatible: bool,
    pub warnings: Vec<String>,
    pub newly_occupied: Vec<EndpointRecord>,
    pub released: Vec<EndpointRecord>,
    pub changed: Vec<EndpointChange>,
    pub excluded_ranges_added: Vec<crate::schema::ExcludedRangeDocument>,
    pub excluded_ranges_removed: Vec<crate::schema::ExcludedRangeDocument>,
    pub summary: DiffSummary,
}

impl DiffResult {
    pub fn has_changes(&self) -> bool {
        self.summary.newly_occupied > 0
            || self.summary.released > 0
            || self.summary.changed > 0
            || self.summary.excluded_added > 0
            || self.summary.excluded_removed > 0
    }
}

fn normalized_documents(document: &PortScopeDocument) -> BTreeMap<EndpointKey, Vec<&PortDocument>> {
    let mut groups: BTreeMap<EndpointKey, Vec<&PortDocument>> = BTreeMap::new();
    for port in &document.ports {
        groups
            .entry(EndpointKey::from_port(port))
            .or_default()
            .push(port);
    }
    groups
}

fn sorted_unique_strings(values: BTreeSet<String>) -> Vec<String> {
    values.into_iter().collect()
}

fn unique_processes(ports: &[&PortDocument]) -> Vec<ProcessDocument> {
    let mut processes: Vec<ProcessDocument> = ports
        .iter()
        .filter_map(|port| port.process.clone())
        .collect();
    processes.sort_by(|left, right| {
        left.pid
            .cmp(&right.pid)
            .then(left.name.cmp(&right.name))
            .then(left.executable_path.cmp(&right.executable_path))
    });
    processes.dedup();
    processes
}

fn unique_mappings(ports: &[&PortDocument]) -> Vec<DockerMappingDocument> {
    let mut mappings: Vec<DockerMappingDocument> = ports
        .iter()
        .flat_map(|port| port.docker_mappings.iter().cloned())
        .collect();
    mappings.sort_by_key(mapping_sort_key);
    mappings.dedup();
    mappings
}

fn mapping_sort_key(mapping: &DockerMappingDocument) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{:?}",
        mapping.container_id,
        mapping.container_port,
        mapping.protocol,
        mapping.host_ip,
        mapping.host_port
    )
}

fn association_key(mapping: &DockerMappingDocument) -> (String, u16, String) {
    (
        mapping.container_id.clone(),
        mapping.container_port,
        mapping.protocol.clone(),
    )
}

fn record_from_ports(key: &EndpointKey, ports: &[&PortDocument]) -> EndpointRecord {
    let states: BTreeSet<String> = ports.iter().map(|port| port.state.clone()).collect();
    let sources: BTreeSet<String> = ports.iter().map(|port| port.source.clone()).collect();
    EndpointRecord {
        protocol: key.protocol.clone(),
        address_family: key.address_family.clone(),
        local_address: key.local_address.clone(),
        local_port: key.local_port,
        states: sorted_unique_strings(states),
        sources: sorted_unique_strings(sources),
        processes: unique_processes(ports),
        docker_mappings: unique_mappings(ports),
    }
}

pub fn describe_process(process: &ProcessDocument) -> String {
    let name = process.name.as_deref().unwrap_or("unknown process");
    let mut text = format!("pid {} ({})", process.pid, name);
    if let Some(path) = process
        .executable_path
        .as_deref()
        .filter(|path| !path.is_empty())
    {
        text.push_str(" [");
        text.push_str(path);
        text.push(']');
    }
    text
}

pub fn describe_processes(processes: &[ProcessDocument]) -> String {
    if processes.is_empty() {
        "none recorded".to_string()
    } else {
        processes
            .iter()
            .map(describe_process)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn optional_field(value: &Option<String>) -> &str {
    value
        .as_deref()
        .filter(|text| !text.is_empty())
        .unwrap_or("-")
}

pub fn describe_mapping(mapping: &DockerMappingDocument) -> String {
    let container_id: String = mapping.container_id.chars().take(12).collect();
    let host = if mapping.host_ip.contains(':') {
        format!("[{}]:{}", mapping.host_ip, mapping.host_port)
    } else {
        format!("{}:{}", mapping.host_ip, mapping.host_port)
    };
    let compose = match (
        mapping.compose_project.as_deref(),
        mapping.compose_service.as_deref(),
    ) {
        (Some(project), Some(service)) => format!("{project}/{service}"),
        (Some(project), None) => project.to_string(),
        (None, Some(service)) => service.to_string(),
        (None, None) => "-".to_string(),
    };
    format!(
        "{} ({}) image={} {}:{} -> {}/{} container_ip={} status={} compose={} workdir={} context={}",
        mapping.container_name,
        container_id,
        mapping.image,
        host,
        mapping.protocol.to_uppercase(),
        mapping.container_port,
        mapping.protocol,
        optional_field(&mapping.container_ip),
        optional_field(&mapping.container_status),
        compose,
        optional_field(&mapping.compose_working_dir),
        mapping.context.as_deref().unwrap_or("-"),
    )
}

fn mapping_metadata_description(mapping: &DockerMappingDocument) -> String {
    format!(
        "name={} image={} container_ip={} status={} compose_project={} compose_service={} workdir={} context={}",
        mapping.container_name,
        mapping.image,
        optional_field(&mapping.container_ip),
        optional_field(&mapping.container_status),
        mapping.compose_project.as_deref().unwrap_or("-"),
        mapping.compose_service.as_deref().unwrap_or("-"),
        mapping.compose_working_dir.as_deref().unwrap_or("-"),
        mapping.context.as_deref().unwrap_or("-"),
    )
}

pub fn compare_port_documents(
    before_ports: &[&PortDocument],
    after_ports: &[&PortDocument],
) -> Vec<DiffAttributeChange> {
    endpoint_attribute_changes(before_ports, after_ports)
}

fn endpoint_attribute_changes(
    before_ports: &[&PortDocument],
    after_ports: &[&PortDocument],
) -> Vec<DiffAttributeChange> {
    let mut changes = Vec::new();

    let before_processes = unique_processes(before_ports);
    let after_processes = unique_processes(after_ports);
    if before_processes != after_processes {
        changes.push(DiffAttributeChange {
            attribute: "process".to_string(),
            before: Some(describe_processes(&before_processes)),
            after: Some(describe_processes(&after_processes)),
        });
    }

    let before_states: BTreeSet<String> =
        before_ports.iter().map(|port| port.state.clone()).collect();
    let after_states: BTreeSet<String> =
        after_ports.iter().map(|port| port.state.clone()).collect();
    if before_states != after_states {
        changes.push(DiffAttributeChange {
            attribute: "state".to_string(),
            before: Some(sorted_unique_strings(before_states).join(", ")),
            after: Some(sorted_unique_strings(after_states).join(", ")),
        });
    }

    let before_sources: BTreeSet<String> = before_ports
        .iter()
        .map(|port| port.source.clone())
        .collect();
    let after_sources: BTreeSet<String> =
        after_ports.iter().map(|port| port.source.clone()).collect();
    if before_sources != after_sources {
        changes.push(DiffAttributeChange {
            attribute: "source".to_string(),
            before: Some(sorted_unique_strings(before_sources).join(", ")),
            after: Some(sorted_unique_strings(after_sources).join(", ")),
        });
    }

    let before_interface: BTreeSet<String> = before_ports
        .iter()
        .map(|port| {
            format!(
                "{}:{}",
                port.interface_scope,
                port.interface.as_deref().unwrap_or("-")
            )
        })
        .collect();
    let after_interface: BTreeSet<String> = after_ports
        .iter()
        .map(|port| {
            format!(
                "{}:{}",
                port.interface_scope,
                port.interface.as_deref().unwrap_or("-")
            )
        })
        .collect();
    if before_interface != after_interface {
        changes.push(DiffAttributeChange {
            attribute: "interface".to_string(),
            before: Some(sorted_unique_strings(before_interface).join(", ")),
            after: Some(sorted_unique_strings(after_interface).join(", ")),
        });
    }

    let before_mappings = unique_mappings(before_ports);
    let after_mappings = unique_mappings(after_ports);
    if before_mappings != after_mappings {
        let mut before_by_assoc: BTreeMap<(String, u16, String), Vec<&DockerMappingDocument>> =
            BTreeMap::new();
        for mapping in &before_mappings {
            before_by_assoc
                .entry(association_key(mapping))
                .or_default()
                .push(mapping);
        }
        let mut after_by_assoc: BTreeMap<(String, u16, String), Vec<&DockerMappingDocument>> =
            BTreeMap::new();
        for mapping in &after_mappings {
            after_by_assoc
                .entry(association_key(mapping))
                .or_default()
                .push(mapping);
        }

        let before_associations: BTreeSet<(String, u16, String)> =
            before_by_assoc.keys().cloned().collect();
        let after_associations: BTreeSet<(String, u16, String)> =
            after_by_assoc.keys().cloned().collect();
        let shared: Vec<(String, u16, String)> = before_associations
            .intersection(&after_associations)
            .cloned()
            .collect();
        if !before_associations.is_empty() && !after_associations.is_empty() && shared.is_empty() {
            let describe_associations = |keys: &BTreeSet<(String, u16, String)>| -> String {
                keys.iter()
                    .map(|(id, port, protocol)| {
                        format!(
                            "{} ({}/{})",
                            id.chars().take(12).collect::<String>(),
                            port,
                            protocol
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let container_names =
                |maps: &BTreeMap<(String, u16, String), Vec<&DockerMappingDocument>>| -> String {
                    maps.values()
                        .flatten()
                        .map(|mapping| {
                            format!(
                                "{} ({})",
                                mapping.container_name,
                                mapping.container_id.chars().take(12).collect::<String>()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
            changes.push(DiffAttributeChange {
                attribute: "container_association".to_string(),
                before: Some(format!(
                    "{} [{}]",
                    container_names(&before_by_assoc),
                    describe_associations(&before_associations)
                )),
                after: Some(format!(
                    "{} [{}]",
                    container_names(&after_by_assoc),
                    describe_associations(&after_associations)
                )),
            });
        }

        for key_assoc in before_associations.difference(&after_associations) {
            for mapping in before_by_assoc.get(key_assoc).into_iter().flatten() {
                changes.push(DiffAttributeChange {
                    attribute: "docker_mapping_removed".to_string(),
                    before: Some(describe_mapping(mapping)),
                    after: None,
                });
            }
        }
        for key_assoc in after_associations.difference(&before_associations) {
            for mapping in after_by_assoc.get(key_assoc).into_iter().flatten() {
                changes.push(DiffAttributeChange {
                    attribute: "docker_mapping_added".to_string(),
                    before: None,
                    after: Some(describe_mapping(mapping)),
                });
            }
        }
        for key_assoc in &shared {
            let before_list = before_by_assoc.get(key_assoc).cloned().unwrap_or_default();
            let after_list = after_by_assoc.get(key_assoc).cloned().unwrap_or_default();
            let before_desc: BTreeSet<String> = before_list
                .iter()
                .map(|mapping| mapping_metadata_description(mapping))
                .collect();
            let after_desc: BTreeSet<String> = after_list
                .iter()
                .map(|mapping| mapping_metadata_description(mapping))
                .collect();
            if before_desc != after_desc {
                changes.push(DiffAttributeChange {
                    attribute: "docker_metadata".to_string(),
                    before: Some(before_desc.into_iter().collect::<Vec<_>>().join(" | ")),
                    after: Some(after_desc.into_iter().collect::<Vec<_>>().join(" | ")),
                });
            }
        }
    }

    changes
}

pub fn summarize_ports(ports: &[&PortDocument]) -> EndpointRecord {
    let key = EndpointKey::from_port(ports[0]);
    record_from_ports(&key, ports)
}

fn excluded_token(range: &crate::schema::ExcludedRangeDocument) -> String {
    format!(
        "{} {} {}-{} (administered={})",
        range.address_family, range.protocol, range.start, range.end, range.administered
    )
}

fn collect_warnings(before: &PortScopeDocument, after: &PortScopeDocument) -> Vec<String> {
    let mut warnings = Vec::new();
    if before.system.hostname != after.system.hostname {
        warnings.push(format!(
            "snapshots were captured on different hosts ('{}' vs '{}')",
            before.system.hostname, after.system.hostname
        ));
    }
    if before.filters.scope != after.filters.scope {
        warnings.push(format!(
            "snapshots use different scopes ('{}' vs '{}'); results may compare different kinds of entries",
            before.filters.scope, after.filters.scope
        ));
    }
    if before.filters.protocol != after.filters.protocol {
        warnings.push(format!(
            "snapshots use different protocol filters ('{}' vs '{}')",
            before.filters.protocol, after.filters.protocol
        ));
    }
    if before.filters.all_states != after.filters.all_states {
        warnings.push(format!(
            "snapshots use different TCP state scopes (all_states {} vs {})",
            before.filters.all_states, after.filters.all_states
        ));
    }
    if before.filters.requested_range != after.filters.requested_range {
        let format_range = |range: &Option<PortRangeDocument>| match range {
            Some(range) => format!("{}-{}", range.start, range.end),
            None => "all ports".to_string(),
        };
        warnings.push(format!(
            "snapshots use different port range filters ({} vs {})",
            format_range(&before.filters.requested_range),
            format_range(&after.filters.requested_range)
        ));
    }
    let before_running = before.docker.status == "running";
    let after_running = after.docker.status == "running";
    if before_running != after_running {
        warnings.push(format!(
            "Docker was not inspected consistently (before: {}, after: {}); Docker mapping differences may be incomplete",
            before.docker.status, after.docker.status
        ));
    } else if before_running && before.docker.context != after.docker.context {
        warnings.push(format!(
            "snapshots were captured with different Docker contexts ('{}' vs '{}')",
            before.docker.context.as_deref().unwrap_or("default"),
            after.docker.context.as_deref().unwrap_or("default")
        ));
    }
    if !before.excluded_query_errors.is_empty() || !after.excluded_query_errors.is_empty() {
        warnings.push(
            "one or both snapshots contain Windows excluded-port query errors; excluded range comparison may be incomplete"
                .to_string(),
        );
    }
    warnings
}

pub fn diff_documents(before: &PortScopeDocument, after: &PortScopeDocument) -> DiffResult {
    let before_groups = normalized_documents(before);
    let after_groups = normalized_documents(after);

    let mut newly_occupied = Vec::new();
    let mut released = Vec::new();
    let mut changed = Vec::new();

    for (key, after_ports) in &after_groups {
        match before_groups.get(key) {
            None => newly_occupied.push(record_from_ports(key, after_ports)),
            Some(before_ports) => {
                let changes = endpoint_attribute_changes(before_ports, after_ports);
                if !changes.is_empty() {
                    changed.push(EndpointChange {
                        endpoint: key.clone(),
                        changes,
                    });
                }
            }
        }
    }
    for (key, before_ports) in &before_groups {
        if !after_groups.contains_key(key) {
            released.push(record_from_ports(key, before_ports));
        }
    }

    let before_excluded: BTreeMap<String, crate::schema::ExcludedRangeDocument> = before
        .excluded_port_ranges
        .iter()
        .map(|range| (excluded_token(range), range.clone()))
        .collect();
    let after_excluded: BTreeMap<String, crate::schema::ExcludedRangeDocument> = after
        .excluded_port_ranges
        .iter()
        .map(|range| (excluded_token(range), range.clone()))
        .collect();
    let excluded_ranges_added: Vec<_> = after_excluded
        .iter()
        .filter(|(token, _)| !before_excluded.contains_key(*token))
        .map(|(_, range)| range.clone())
        .collect();
    let excluded_ranges_removed: Vec<_> = before_excluded
        .iter()
        .filter(|(token, _)| !after_excluded.contains_key(*token))
        .map(|(_, range)| range.clone())
        .collect();

    let warnings = collect_warnings(before, after);
    let summary = DiffSummary {
        newly_occupied: newly_occupied.len(),
        released: released.len(),
        changed: changed.len(),
        excluded_added: excluded_ranges_added.len(),
        excluded_removed: excluded_ranges_removed.len(),
        warnings: warnings.len(),
    };

    DiffResult {
        schema_version: SCHEMA_VERSION.to_string(),
        document_type: "diff".to_string(),
        before: DiffSnapshotMeta::from_document(before),
        after: DiffSnapshotMeta::from_document(after),
        compatible: warnings.is_empty(),
        warnings,
        newly_occupied,
        released,
        changed,
        excluded_ranges_added,
        excluded_ranges_removed,
        summary,
    }
}

pub fn diff_to_json(result: &DiffResult) -> Result<String, AppError> {
    let mut text = serde_json::to_string_pretty(result)
        .map_err(|error| AppError::message(format!("failed to serialize diff JSON: {error}")))?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{DockerDocument, ExcludedRangeDocument, FilterDocument, SystemDocument};

    #[allow(clippy::too_many_arguments)]
    fn test_document(
        name: &str,
        hostname: &str,
        scope: &str,
        protocol: &str,
        all_states: bool,
        docker_status: &str,
        docker_context: Option<&str>,
        ports: Vec<PortDocument>,
        excluded: Vec<ExcludedRangeDocument>,
    ) -> PortScopeDocument {
        PortScopeDocument {
            schema_version: SCHEMA_VERSION.to_string(),
            document_type: "snapshot".to_string(),
            generated_at: "2026-12-16T10:00:00Z".to_string(),
            snapshot_name: Some(name.to_string()),
            system: SystemDocument {
                hostname: hostname.to_string(),
                operating_system: "Windows 11 Test".to_string(),
            },
            filters: FilterDocument {
                scope: scope.to_string(),
                protocol: protocol.to_string(),
                detail: "detailed".to_string(),
                all_states,
                requested_range: None,
            },
            docker: DockerDocument {
                status: docker_status.to_string(),
                context: docker_context.map(str::to_string),
                warning: None,
                metadata_enriched: docker_status == "running",
                inspect_succeeded: docker_status == "running",
                containers: Vec::new(),
                mappings: Vec::new(),
            },
            ports,
            free_ranges: Vec::new(),
            excluded_port_ranges: excluded,
            excluded_query_errors: Vec::new(),
            network_interfaces: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn test_port(
        protocol: &str,
        family: &str,
        address: &str,
        port: u16,
        state: &str,
        source: &str,
        pid: Option<u32>,
        name: Option<&str>,
    ) -> PortDocument {
        PortDocument {
            protocol: protocol.to_string(),
            address_family: family.to_string(),
            local_address: address.to_string(),
            local_scope_id: 0,
            local_port: port,
            remote_address: None,
            remote_port: None,
            remote_scope_id: 0,
            state: state.to_string(),
            source: source.to_string(),
            interface_scope: "wildcard".to_string(),
            interface: None,
            process: pid.map(|pid| ProcessDocument {
                pid,
                name: name.map(str::to_string),
                executable_path: Some(format!(r"C:\apps\{}.exe", name.unwrap_or("unknown"))),
            }),
            docker_mappings: Vec::new(),
        }
    }

    fn test_mapping(
        container: &str,
        container_id: &str,
        image: &str,
        host_port: u16,
        container_port: u16,
        compose_project: Option<&str>,
    ) -> DockerMappingDocument {
        DockerMappingDocument {
            context: Some("desktop-linux".to_string()),
            container_name: container.to_string(),
            container_id: container_id.to_string(),
            image: image.to_string(),
            container_status: Some("Up 5 minutes".to_string()),
            container_ip: Some("172.18.0.4".to_string()),
            compose_project: compose_project.map(str::to_string),
            compose_service: Some(container.to_string()),
            compose_working_dir: None,
            host_ip: "0.0.0.0".to_string(),
            host_port,
            container_port,
            protocol: "tcp".to_string(),
        }
    }

    fn empty_requested(
        before_ports: Vec<PortDocument>,
        after_ports: Vec<PortDocument>,
    ) -> DiffResult {
        let before = test_document(
            "before",
            "TEST-PC",
            "snapshot",
            "both",
            false,
            "disabled",
            None,
            before_ports,
            Vec::new(),
        );
        let after = test_document(
            "after",
            "TEST-PC",
            "snapshot",
            "both",
            false,
            "disabled",
            None,
            after_ports,
            Vec::new(),
        );
        diff_documents(&before, &after)
    }

    #[test]
    fn endpoint_identity_ignores_pid_change_and_reports_process_attribute() {
        let before = vec![test_port(
            "tcp",
            "ipv4",
            "127.0.0.1",
            8080,
            "LISTENING",
            "windows",
            Some(100),
            Some("python.exe"),
        )];
        let after = vec![test_port(
            "tcp",
            "ipv4",
            "127.0.0.1",
            8080,
            "LISTENING",
            "windows",
            Some(250),
            Some("python.exe"),
        )];
        let result = empty_requested(before, after);
        assert!(result.newly_occupied.is_empty());
        assert!(result.released.is_empty());
        assert_eq!(result.changed.len(), 1);
        let change = &result.changed[0];
        assert_eq!(change.endpoint.local_port, 8080);
        assert_eq!(change.changes.len(), 1);
        assert_eq!(change.changes[0].attribute, "process");
        assert!(
            change.changes[0]
                .before
                .as_ref()
                .unwrap()
                .contains("pid 100")
        );
        assert!(
            change.changes[0]
                .after
                .as_ref()
                .unwrap()
                .contains("pid 250")
        );
    }

    #[test]
    fn reports_added_and_released_endpoints_by_protocol_address_family_and_port() {
        let before = vec![
            test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(1),
                Some("a.exe"),
            ),
            test_port(
                "udp",
                "ipv4",
                "0.0.0.0",
                8080,
                "BOUND",
                "windows",
                Some(2),
                Some("b.exe"),
            ),
        ];
        let after = vec![
            test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(1),
                Some("a.exe"),
            ),
            test_port(
                "tcp",
                "ipv6",
                "::",
                8080,
                "LISTENING",
                "windows",
                Some(3),
                Some("c.exe"),
            ),
            test_port(
                "tcp",
                "ipv4",
                "127.0.0.1",
                9000,
                "LISTENING",
                "windows",
                Some(4),
                Some("d.exe"),
            ),
        ];
        let result = empty_requested(before, after);
        assert_eq!(result.summary.newly_occupied, 2);
        assert_eq!(result.summary.released, 1);
        assert_eq!(result.summary.changed, 0);
        assert!(
            result
                .newly_occupied
                .iter()
                .any(|record| record.protocol == "tcp"
                    && record.address_family == "ipv6"
                    && record.local_port == 8080)
        );
        assert!(
            result
                .newly_occupied
                .iter()
                .any(|record| record.address_family == "ipv4" && record.local_port == 9000)
        );
        assert_eq!(result.released[0].protocol, "udp");
        assert_eq!(result.released[0].local_port, 8080);
    }

    #[test]
    fn aggregates_duplicate_endpoint_entries_without_false_changes() {
        let before = vec![
            test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(10),
                Some("a.exe"),
            ),
            test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(10),
                Some("a.exe"),
            ),
        ];
        let after = vec![
            test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(10),
                Some("a.exe"),
            ),
            test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(10),
                Some("a.exe"),
            ),
            test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(11),
                Some("b.exe"),
            ),
        ];
        let result = empty_requested(before, after);
        assert!(result.newly_occupied.is_empty());
        assert!(result.released.is_empty());
        assert_eq!(result.changed.len(), 1);
        let processes = &result.changed[0].changes;
        assert!(processes.iter().any(|change| change.attribute == "process"));

        let before = vec![test_port(
            "tcp",
            "ipv4",
            "0.0.0.0",
            8080,
            "LISTENING",
            "windows",
            Some(10),
            Some("a.exe"),
        )];
        let after = vec![
            test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(10),
                Some("a.exe"),
            ),
            test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(10),
                Some("a.exe"),
            ),
        ];
        let result = empty_requested(before, after);
        assert!(result.newly_occupied.is_empty());
        assert!(result.released.is_empty());
        assert!(result.changed.is_empty());
    }

    #[test]
    fn docker_mapping_additions_removals_metadata_and_container_association_changes() {
        let mut before_port = test_port(
            "tcp",
            "ipv4",
            "0.0.0.0",
            8080,
            "LISTENING",
            "windows",
            Some(10),
            Some("docker.exe"),
        );
        before_port.docker_mappings = vec![test_mapping(
            "web",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "nginx:1",
            8080,
            80,
            Some("shop"),
        )];
        let mut after_port = before_port.clone();
        after_port.docker_mappings = vec![
            test_mapping(
                "web",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "nginx:2",
                8080,
                80,
                Some("shop"),
            ),
            test_mapping(
                "api",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "api:1",
                8080,
                8081,
                Some("shop"),
            ),
        ];
        let result = empty_requested(vec![before_port.clone()], vec![after_port]);
        assert_eq!(result.changed.len(), 1);
        let attrs: Vec<&str> = result.changed[0]
            .changes
            .iter()
            .map(|change| change.attribute.as_str())
            .collect();
        assert!(attrs.contains(&"docker_mapping_added"));
        assert!(attrs.contains(&"docker_metadata"));

        let mut removed_port = before_port.clone();
        removed_port.docker_mappings.clear();
        let result = empty_requested(vec![before_port.clone()], vec![removed_port]);
        let attrs: Vec<&str> = result.changed[0]
            .changes
            .iter()
            .map(|change| change.attribute.as_str())
            .collect();
        assert!(attrs.contains(&"docker_mapping_removed"));

        let mut replaced_port = before_port;
        replaced_port.docker_mappings = vec![test_mapping(
            "api",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "api:1",
            8080,
            80,
            Some("shop"),
        )];
        let result = empty_requested(
            vec![{
                let mut port = replaced_port.clone();
                port.docker_mappings = vec![test_mapping(
                    "web",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "nginx:1",
                    8080,
                    80,
                    Some("shop"),
                )];
                port
            }],
            vec![replaced_port],
        );
        let attrs: Vec<&str> = result.changed[0]
            .changes
            .iter()
            .map(|change| change.attribute.as_str())
            .collect();
        assert!(attrs.contains(&"container_association"));
        assert!(attrs.contains(&"docker_mapping_removed"));
        assert!(attrs.contains(&"docker_mapping_added"));
    }

    #[test]
    fn excluded_range_changes_are_reported() {
        let range = |start, end, administered| ExcludedRangeDocument {
            address_family: "ipv4".to_string(),
            protocol: "tcp".to_string(),
            start,
            end,
            port_count: end as u32 - start as u32 + 1,
            administered,
        };
        let before = test_document(
            "before",
            "TEST-PC",
            "snapshot",
            "both",
            false,
            "disabled",
            None,
            Vec::new(),
            vec![range(50000, 50009, true)],
        );
        let after = test_document(
            "after",
            "TEST-PC",
            "snapshot",
            "both",
            false,
            "disabled",
            None,
            Vec::new(),
            vec![range(50000, 50009, true), range(60000, 60000, false)],
        );
        let result = diff_documents(&before, &after);
        assert_eq!(result.summary.excluded_added, 1);
        assert_eq!(result.summary.excluded_removed, 0);
        assert_eq!(result.excluded_ranges_added[0].start, 60000);
    }

    #[test]
    fn incompatible_scopes_and_filters_generate_warnings_but_still_diff() {
        let before_port = test_port(
            "tcp",
            "ipv4",
            "0.0.0.0",
            8080,
            "LISTENING",
            "windows",
            Some(1),
            Some("a.exe"),
        );
        let after_port = test_port(
            "tcp",
            "ipv4",
            "0.0.0.0",
            8080,
            "LISTENING",
            "windows",
            Some(1),
            Some("a.exe"),
        );
        let before = test_document(
            "before",
            "HOST-A",
            "occupied",
            "tcp",
            false,
            "running",
            Some("desktop-linux"),
            vec![before_port],
            Vec::new(),
        );
        let after = test_document(
            "after",
            "HOST-B",
            "free",
            "udp",
            true,
            "disabled",
            None,
            vec![after_port],
            Vec::new(),
        );
        let result = diff_documents(&before, &after);
        assert!(!result.compatible);
        assert_eq!(result.warnings.len(), 5);
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("different hosts"))
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("different scopes"))
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("different protocol filters"))
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("TCP state scopes"))
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("Docker was not inspected consistently"))
        );
        assert!(result.newly_occupied.is_empty());
    }

    #[test]
    fn diff_json_is_structured_and_valid() {
        let result = empty_requested(
            vec![test_port(
                "tcp",
                "ipv4",
                "0.0.0.0",
                8080,
                "LISTENING",
                "windows",
                Some(1),
                Some("a.exe"),
            )],
            vec![],
        );
        let json = diff_to_json(&result).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["schema_version"], "1.0");
        assert_eq!(value["document_type"], "diff");
        assert_eq!(value["summary"]["released"], 1);
        assert_eq!(value["released"][0]["local_port"], 8080);
        assert_eq!(value["released"][0]["processes"][0]["pid"], 1);
        assert!(value["summary"]["newly_occupied"].is_number());
    }
}
