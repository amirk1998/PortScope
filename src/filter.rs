use std::fmt::Write as _;
use std::net::IpAddr;

use crate::cli::ProtocolFilter;
use crate::model::{
    AddressFamily, EntrySource, NetworkInterface, PortEntry, PortRange, interface_for_ip,
};

#[derive(Debug, Clone, Default)]
pub struct EntryFilter {
    pub protocol: Option<ProtocolFilter>,
    pub port: Option<u16>,
    pub port_range: Option<PortRange>,
    pub address: Option<String>,
    pub family: Option<AddressFamily>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    pub container: Option<String>,
    pub image: Option<String>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    pub interface: Option<String>,
    pub state: Option<String>,
    pub docker: bool,
    pub source: Option<EntrySource>,
}

impl EntryFilter {
    pub fn is_empty(&self) -> bool {
        self.protocol.is_none()
            && self.port.is_none()
            && self.port_range.is_none()
            && self.address.is_none()
            && self.family.is_none()
            && self.process.is_none()
            && self.pid.is_none()
            && self.container.is_none()
            && self.image.is_none()
            && self.compose_project.is_none()
            && self.compose_service.is_none()
            && self.interface.is_none()
            && self.state.is_none()
            && !self.docker
            && self.source.is_none()
    }

    pub fn validate(&self) -> Result<(), String> {
        if let (Some(port), Some(range)) = (self.port, self.port_range) {
            if !range.contains(port) {
                return Err(format!(
                    "port {port} is outside --port-range {}; remove one of the conflicting filters",
                    range.compact()
                ));
            }
        }
        if self
            .address
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err("--address cannot be empty".to_string());
        }
        if self
            .process
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err("--process cannot be empty".to_string());
        }
        if self
            .interface
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err("--interface cannot be empty".to_string());
        }
        Ok(())
    }

    pub fn matches(&self, entry: &PortEntry, interfaces: &[NetworkInterface]) -> bool {
        if let Some(protocol) = self.protocol {
            if !protocol.matches(entry.protocol) {
                return false;
            }
        }
        if let Some(port) = self.port {
            if entry.local_port != port {
                return false;
            }
        }
        if let Some(range) = self.port_range {
            if !range.contains(entry.local_port) {
                return false;
            }
        }
        if let Some(family) = self.family {
            if entry.address_family != family {
                return false;
            }
        }
        if let Some(address) = self.address.as_deref() {
            if !matches_address(entry, address) {
                return false;
            }
        }
        if let Some(query) = self.process.as_deref() {
            let query = query.to_lowercase();
            let matches_name = entry
                .process_name
                .as_deref()
                .is_some_and(|name| name.to_lowercase().contains(&query));
            let matches_path = entry
                .executable_path
                .as_deref()
                .is_some_and(|path| path.to_lowercase().contains(&query));
            if !matches_name && !matches_path {
                return false;
            }
        }
        if let Some(pid) = self.pid {
            if entry.pid != Some(pid) {
                return false;
            }
        }
        if self.docker && !(entry.is_docker_only() || !entry.docker_mappings.is_empty()) {
            return false;
        }
        if let Some(source) = self.source {
            if entry.source != source {
                return false;
            }
        }
        if let Some(query) = self.container.as_deref() {
            let query = query.to_lowercase();
            let found = entry.docker_mappings.iter().any(|mapping| {
                mapping.container_name.to_lowercase().contains(&query)
                    || mapping.container_id.to_lowercase().contains(&query)
            });
            if !found {
                return false;
            }
        }
        if let Some(query) = self.image.as_deref() {
            let query = query.to_lowercase();
            if !entry
                .docker_mappings
                .iter()
                .any(|mapping| mapping.image.to_lowercase().contains(&query))
            {
                return false;
            }
        }
        if let Some(query) = self.compose_project.as_deref() {
            let query = query.to_lowercase();
            if !entry.docker_mappings.iter().any(|mapping| {
                mapping
                    .compose_project
                    .as_deref()
                    .is_some_and(|value| value.to_lowercase().contains(&query))
            }) {
                return false;
            }
        }
        if let Some(query) = self.compose_service.as_deref() {
            let query = query.to_lowercase();
            if !entry.docker_mappings.iter().any(|mapping| {
                mapping
                    .compose_service
                    .as_deref()
                    .is_some_and(|value| value.to_lowercase().contains(&query))
            }) {
                return false;
            }
        }
        if let Some(query) = self.state.as_deref() {
            let query = query.to_lowercase();
            if !entry.state.label().to_lowercase().contains(&query) {
                return false;
            }
        }
        if let Some(query) = self.interface.as_deref() {
            let query = query.to_lowercase();
            // Wildcard bindings are never attributed to a specific interface.
            if entry.local_ip.is_unspecified() {
                return false;
            }
            let Some(interface) = interface_for_ip(interfaces, entry.local_ip) else {
                return false;
            };
            let name = interface.name.to_lowercase();
            let alias = interface.alias.to_lowercase();
            if !name.contains(&query) && !alias.contains(&query) {
                return false;
            }
        }
        true
    }

    pub fn apply<'a>(
        &self,
        entries: &'a [PortEntry],
        interfaces: &[NetworkInterface],
    ) -> Vec<&'a PortEntry> {
        entries
            .iter()
            .filter(|entry| self.matches(entry, interfaces))
            .collect()
    }

    pub fn apply_refs<'a>(
        &self,
        entries: &[&'a PortEntry],
        interfaces: &[NetworkInterface],
    ) -> Vec<&'a PortEntry> {
        entries
            .iter()
            .copied()
            .filter(|entry| self.matches(entry, interfaces))
            .collect()
    }
}

fn matches_address(entry: &PortEntry, address: &str) -> bool {
    let trimmed = address.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return entry.local_ip == ip;
    }
    let needle = trimmed.to_lowercase();
    entry.local_ip_text().to_lowercase().contains(&needle)
        || entry.local_endpoint().to_lowercase().contains(&needle)
}

pub fn search_haystack(entry: &PortEntry, interfaces: &[NetworkInterface]) -> String {
    let mut haystack = String::new();
    let _ = write!(
        haystack,
        "{} {} {} {} {}",
        entry.protocol.lower(),
        entry.protocol.as_str(),
        entry.address_family.lower(),
        entry.address_family.as_str(),
        entry.local_endpoint()
    );
    let _ = write!(haystack, " {} {}", entry.local_ip_text(), entry.local_port);
    if let Some(remote) = entry.remote_endpoint() {
        let _ = write!(haystack, " {remote}");
    }
    let _ = write!(
        haystack,
        " {} {}",
        entry.state.label(),
        entry.source.as_str()
    );
    if let Some(pid) = entry.pid {
        let _ = write!(haystack, " {pid}");
    }
    if let Some(name) = entry.process_name.as_deref() {
        let _ = write!(haystack, " {name}");
    }
    if let Some(path) = entry.executable_path.as_deref() {
        let _ = write!(haystack, " {path}");
    }
    for mapping in &entry.docker_mappings {
        haystack.push_str(" docker");
        let _ = write!(
            haystack,
            " {} {} {} {} {} {} {} {} {} {} {} {}",
            mapping.container_name,
            mapping.container_id,
            mapping.short_container_id(),
            mapping.image,
            mapping.compose_project.as_deref().unwrap_or(""),
            mapping.compose_service.as_deref().unwrap_or(""),
            mapping.compose_working_dir.as_deref().unwrap_or(""),
            mapping.container_status.as_deref().unwrap_or(""),
            mapping
                .container_ip
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            mapping.host_endpoint(),
            mapping.protocol.lower(),
            mapping.context.as_deref().unwrap_or("")
        );
        let _ = write!(haystack, " {}", mapping.container_port);
    }
    if let Some(interface) = interface_for_ip(interfaces, entry.local_ip) {
        let _ = write!(
            haystack,
            " {} {} {}",
            interface.name, interface.alias, interface.status
        );
    } else if entry.local_ip.is_loopback() {
        haystack.push_str(" loopback");
    } else if entry.local_ip.is_unspecified() {
        haystack.push_str(" wildcard all-interfaces");
    }
    haystack.to_lowercase()
}

pub fn matches_search(entry: &PortEntry, interfaces: &[NetworkInterface], query: &str) -> bool {
    let haystack = search_haystack(entry, interfaces);
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|token| token.to_lowercase())
        .collect();
    if tokens.is_empty() {
        return true;
    }
    tokens.iter().all(|token| haystack.contains(token))
}

pub fn search_entries<'a>(
    entries: &'a [PortEntry],
    interfaces: &[NetworkInterface],
    query: &str,
) -> Vec<&'a PortEntry> {
    entries
        .iter()
        .filter(|entry| matches_search(entry, interfaces, query))
        .collect()
}

pub fn search_entries_refs<'a>(
    entries: &[&'a PortEntry],
    interfaces: &[NetworkInterface],
    query: &str,
) -> Vec<&'a PortEntry> {
    entries
        .iter()
        .copied()
        .filter(|entry| matches_search(entry, interfaces, query))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AddressFamily, DockerMapping, EntrySource, PortEntry, Protocol, SocketState,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn interface() -> NetworkInterface {
        NetworkInterface {
            name: "Wi-Fi".to_string(),
            alias: "Intel(R) Wi-Fi 6 AX201".to_string(),
            index: 12,
            status: "up".to_string(),
            ipv4_addresses: vec![Ipv4Addr::new(192, 168, 1, 50)],
            ipv6_addresses: vec!["fe80::1".parse::<Ipv6Addr>().unwrap()],
        }
    }

    fn entry(
        protocol: Protocol,
        ip: IpAddr,
        port: u16,
        pid: Option<u32>,
        process: Option<&str>,
        docker: Option<&str>,
    ) -> PortEntry {
        let mapping = docker.map(|name| DockerMapping {
            context: Some("desktop-linux".to_string()),
            container_name: name.to_string(),
            container_id: format!("{name}0123456789abcdef0123456789abcdef"),
            image: "postgres:16".to_string(),
            container_status: Some("Up 2 hours".to_string()),
            container_ip: Some(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 2))),
            compose_project: Some("myproject".to_string()),
            compose_service: Some(name.to_string()),
            compose_working_dir: Some("/srv/app".to_string()),
            host_ip: ip,
            host_port: port,
            container_port: 5432,
            protocol,
        });
        PortEntry {
            protocol,
            address_family: AddressFamily::from_ip(ip),
            local_ip: ip,
            local_scope_id: 0,
            local_port: port,
            remote_ip: None,
            remote_scope_id: 0,
            remote_port: None,
            state: if protocol == Protocol::Tcp {
                SocketState::Listening
            } else {
                SocketState::Bound
            },
            pid,
            process_name: process.map(str::to_string),
            executable_path: process.map(|name| format!(r"C:\Program Files\{name}")),
            docker_mappings: mapping.into_iter().collect(),
            source: if pid.is_some() {
                EntrySource::Windows
            } else {
                EntrySource::Docker
            },
        }
    }

    fn sample_entries() -> Vec<PortEntry> {
        vec![
            entry(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                5432,
                Some(400),
                Some("postgres.exe"),
                Some("db"),
            ),
            entry(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                8000,
                Some(500),
                Some("python.exe"),
                None,
            ),
            entry(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                9000,
                Some(600),
                Some("node.exe"),
                None,
            ),
            entry(
                Protocol::Udp,
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                5353,
                Some(700),
                Some("svc.exe"),
                None,
            ),
            entry(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                8080,
                None,
                None,
                Some("web"),
            ),
        ]
    }

    #[test]
    fn filters_by_protocol_port_range_and_address() {
        let interfaces = vec![interface()];
        let entries = sample_entries();

        let filter = EntryFilter {
            protocol: Some(ProtocolFilter::Udp),
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].local_port, 5353);

        let filter = EntryFilter {
            port_range: Some(PortRange {
                start: 8000,
                end: 9000,
            }),
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 3);

        let filter = EntryFilter {
            address: Some("127.0.0.1".to_string()),
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].local_port, 8000);

        let filter = EntryFilter {
            family: Some(AddressFamily::Ipv6),
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].local_port, 5353);

        let filter = EntryFilter {
            port: Some(5432),
            port_range: Some(PortRange {
                start: 6000,
                end: 7000,
            }),
            ..Default::default()
        };
        assert!(filter.validate().is_err());
    }

    #[test]
    fn filters_by_process_pid_docker_and_compose_metadata_case_insensitively() {
        let interfaces = vec![interface()];
        let entries = sample_entries();

        let filter = EntryFilter {
            process: Some("PYTHON".to_string()),
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].local_port, 8000);

        let filter = EntryFilter {
            pid: Some(400),
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].local_port, 5432);

        let filter = EntryFilter {
            docker: true,
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|item| !item.docker_mappings.is_empty()));

        let filter = EntryFilter {
            container: Some("WEB".to_string()),
            ..Default::default()
        };
        assert_eq!(filter.apply(&entries, &interfaces).len(), 1);

        let filter = EntryFilter {
            image: Some("POSTGRES".to_string()),
            ..Default::default()
        };
        assert_eq!(filter.apply(&entries, &interfaces).len(), 2);

        let filter = EntryFilter {
            compose_project: Some("MyProject".to_string()),
            compose_service: Some("db".to_string()),
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].local_port, 5432);
    }

    #[test]
    fn filters_by_interface_without_attributing_wildcard_bindings() {
        let interfaces = vec![interface()];
        let entries = sample_entries();
        let filter = EntryFilter {
            interface: Some("wi-fi".to_string()),
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].local_port, 9000);

        let filter = EntryFilter {
            interface: Some("intel(r)".to_string()),
            ..Default::default()
        };
        assert_eq!(filter.apply(&entries, &interfaces).len(), 1);

        // Wildcard entries 5432 and 8080 must not match the interface filter.
        assert!(!filter.matches(&entries[0], &interfaces));
    }

    #[test]
    fn filters_by_state_and_combines_dimensions() {
        let interfaces = vec![interface()];
        let entries = sample_entries();
        let filter = EntryFilter {
            state: Some("listen".to_string()),
            protocol: Some(ProtocolFilter::Tcp),
            port_range: Some(PortRange {
                start: 5000,
                end: 9999,
            }),
            ..Default::default()
        };
        let found = filter.apply(&entries, &interfaces);
        assert_eq!(found.len(), 4);

        let filter = EntryFilter {
            state: Some("bound".to_string()),
            ..Default::default()
        };
        assert_eq!(filter.apply(&entries, &interfaces).len(), 1);
    }

    #[test]
    fn search_matches_process_ports_docker_and_interfaces_case_insensitively() {
        let interfaces = vec![interface()];
        let entries = sample_entries();
        assert_eq!(search_entries(&entries, &interfaces, "POSTGRES").len(), 2);
        assert_eq!(search_entries(&entries, &interfaces, "python").len(), 1);
        // Matches the host endpoint on 5432 and the Docker container port 5432.
        assert_eq!(search_entries(&entries, &interfaces, "5432").len(), 2);
        assert_eq!(search_entries(&entries, &interfaces, "docker").len(), 2);
        assert_eq!(search_entries(&entries, &interfaces, "myproject").len(), 2);
        assert_eq!(search_entries(&entries, &interfaces, "wi-fi").len(), 1);
        assert_eq!(search_entries(&entries, &interfaces, "udp svc").len(), 1);
        assert!(search_entries(&entries, &interfaces, "redis").is_empty());
        let haystack = search_haystack(&entries[0], &interfaces);
        assert!(haystack.contains("wildcard"));
        assert!(haystack.contains("postgres.exe"));
        assert!(haystack.contains("desktop-linux"));
    }
}
