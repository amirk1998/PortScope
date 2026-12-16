use std::collections::BTreeMap;
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Local;

use crate::cli::ProtocolFilter;
use crate::diff::{self, DiffAttributeChange, EndpointKey, EndpointRecord};
use crate::docker;
use crate::error::AppError;
use crate::model::{DockerSnapshot, DockerStatus, PortEntry};
use crate::scanner;
use crate::schema::{self, PortDocument};

#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub interval: Duration,
    pub docker_interval: Duration,
    pub protocol: ProtocolFilter,
    pub docker: bool,
    pub docker_context: Option<String>,
    pub iterations: Option<u64>,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(3),
            docker_interval: Duration::from_secs(15),
            protocol: ProtocolFilter::Both,
            docker: false,
            docker_context: None,
            iterations: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEventKind {
    PortAdded,
    PortReleased,
    ProcessChanged,
    StateChanged,
    SourceChanged,
    InterfaceChanged,
    DockerMappingAdded,
    DockerMappingRemoved,
    DockerMetadataChanged,
    ContainerAssociationChanged,
    OtherChanged,
}

impl WatchEventKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::PortAdded => "NEW PORT DETECTED",
            Self::PortReleased => "PORT RELEASED",
            Self::ProcessChanged => "PROCESS CHANGED",
            Self::StateChanged => "PORT STATE CHANGED",
            Self::SourceChanged => "PORT SOURCE CHANGED",
            Self::InterfaceChanged => "INTERFACE CHANGED",
            Self::DockerMappingAdded => "DOCKER MAPPING ADDED",
            Self::DockerMappingRemoved => "DOCKER MAPPING REMOVED",
            Self::DockerMetadataChanged => "DOCKER METADATA CHANGED",
            Self::ContainerAssociationChanged => "CONTAINER ASSOCIATION CHANGED",
            Self::OtherChanged => "PORT CHANGED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEvent {
    pub kind: WatchEventKind,
    pub endpoint: EndpointKey,
    pub detail: String,
}

pub fn format_watch_event(timestamp: &str, event: &WatchEvent) -> String {
    if event.detail.is_empty() {
        format!(
            "[{timestamp}] {} {}",
            event.kind.label(),
            event.endpoint.display_endpoint()
        )
    } else {
        format!(
            "[{timestamp}] {} {} - {}",
            event.kind.label(),
            event.endpoint.display_endpoint(),
            event.detail
        )
    }
}

fn group_documents(documents: &[PortDocument]) -> BTreeMap<EndpointKey, Vec<&PortDocument>> {
    let mut grouped: BTreeMap<EndpointKey, Vec<&PortDocument>> = BTreeMap::new();
    for document in documents {
        grouped
            .entry(EndpointKey::from_port(document))
            .or_default()
            .push(document);
    }
    grouped
}

fn describe_record(record: &EndpointRecord) -> String {
    let mut parts = Vec::new();
    if !record.states.is_empty() {
        parts.push(format!("state {}", record.states.join("/")));
    }
    if record.processes.is_empty() {
        if record.sources.iter().all(|source| source == "docker") && !record.sources.is_empty() {
            parts.push("no host socket owner (Docker-published only)".to_string());
        } else {
            parts.push("owner unknown".to_string());
        }
    } else {
        parts.push(format!(
            "owner {}",
            diff::describe_processes(&record.processes)
        ));
    }
    if !record.docker_mappings.is_empty() {
        let names: Vec<String> = record
            .docker_mappings
            .iter()
            .map(|mapping| {
                format!(
                    "{} ({} -> {}/{})",
                    mapping.container_name, mapping.image, mapping.container_port, mapping.protocol
                )
            })
            .collect();
        parts.push(format!("docker {}", names.join(", ")));
    }
    parts.join("; ")
}

fn change_to_event(endpoint: &EndpointKey, change: &DiffAttributeChange) -> WatchEvent {
    let before = change.before.clone().unwrap_or_default();
    let after = change.after.clone().unwrap_or_default();
    let (kind, detail) = match change.attribute.as_str() {
        "process" => (
            WatchEventKind::ProcessChanged,
            format!("{before} -> {after}"),
        ),
        "state" => (WatchEventKind::StateChanged, format!("{before} -> {after}")),
        "source" => (
            WatchEventKind::SourceChanged,
            format!("{before} -> {after}"),
        ),
        "interface" => (
            WatchEventKind::InterfaceChanged,
            format!("{before} -> {after}"),
        ),
        "docker_mapping_added" => (WatchEventKind::DockerMappingAdded, after),
        "docker_mapping_removed" => (WatchEventKind::DockerMappingRemoved, before),
        "docker_metadata" => (
            WatchEventKind::DockerMetadataChanged,
            format!("{before} -> {after}"),
        ),
        "container_association" => (
            WatchEventKind::ContainerAssociationChanged,
            format!("{before} -> {after}"),
        ),
        other => (
            WatchEventKind::OtherChanged,
            format!("{other}: {before} -> {after}"),
        ),
    };
    WatchEvent {
        kind,
        endpoint: endpoint.clone(),
        detail,
    }
}

/// Compares the occupied endpoint documents from two polling cycles and
/// produces watch events. The comparison is pure so it can be unit tested
/// without opening sockets or invoking Docker.
pub fn classify_events(before: &[PortDocument], after: &[PortDocument]) -> Vec<WatchEvent> {
    let old = group_documents(before);
    let new = group_documents(after);
    let mut events = Vec::new();

    for (endpoint, after_ports) in &new {
        match old.get(endpoint) {
            None => {
                let record = diff::summarize_ports(after_ports);
                events.push(WatchEvent {
                    kind: WatchEventKind::PortAdded,
                    endpoint: endpoint.clone(),
                    detail: describe_record(&record),
                });
                for mapping in &record.docker_mappings {
                    events.push(WatchEvent {
                        kind: WatchEventKind::DockerMappingAdded,
                        endpoint: endpoint.clone(),
                        detail: diff::describe_mapping(mapping),
                    });
                }
            }
            Some(before_ports) => {
                for change in diff::compare_port_documents(before_ports, after_ports) {
                    events.push(change_to_event(endpoint, &change));
                }
            }
        }
    }

    for (endpoint, before_ports) in &old {
        if !new.contains_key(endpoint) {
            let record = diff::summarize_ports(before_ports);
            events.push(WatchEvent {
                kind: WatchEventKind::PortReleased,
                endpoint: endpoint.clone(),
                detail: describe_record(&record),
            });
            for mapping in &record.docker_mappings {
                events.push(WatchEvent {
                    kind: WatchEventKind::DockerMappingRemoved,
                    endpoint: endpoint.clone(),
                    detail: diff::describe_mapping(mapping),
                });
            }
        }
    }

    events
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerRefreshNotice {
    Updated { recovered: bool },
    Stale { warning: String, changed: bool },
    Unavailable { warning: String, changed: bool },
}

/// Holds the Docker snapshot used by watch scans. A failed refresh never
/// discards a previously successful snapshot; instead the cache is marked
/// stale and the caller reports the cached timestamp.
#[derive(Debug, Clone)]
pub struct DockerCache {
    snapshot: DockerSnapshot,
    has_successful_snapshot: bool,
    stale: bool,
    last_success_display: Option<String>,
    last_warning: Option<String>,
}

impl DockerCache {
    pub fn new(initial: DockerSnapshot, now_display: &str) -> Self {
        let running = initial.status == DockerStatus::Running;
        Self {
            last_success_display: running.then(|| now_display.to_string()),
            last_warning: initial.warning.clone(),
            has_successful_snapshot: running,
            stale: false,
            snapshot: initial,
        }
    }

    pub fn snapshot(&self) -> &DockerSnapshot {
        &self.snapshot
    }

    pub fn is_stale(&self) -> bool {
        self.stale
    }

    pub fn last_success_display(&self) -> Option<&str> {
        self.last_success_display.as_deref()
    }

    pub fn apply_refresh(
        &mut self,
        fetched: DockerSnapshot,
        now_display: &str,
    ) -> DockerRefreshNotice {
        if fetched.status == DockerStatus::Running {
            let recovered = self.stale || self.snapshot.status != DockerStatus::Running;
            self.snapshot = fetched;
            self.has_successful_snapshot = true;
            self.stale = false;
            self.last_success_display = Some(now_display.to_string());
            self.last_warning = None;
            return DockerRefreshNotice::Updated { recovered };
        }
        let base_warning = fetched
            .warning
            .clone()
            .unwrap_or_else(|| "Docker refresh failed with no error message".to_string());
        if self.has_successful_snapshot {
            self.stale = true;
            let cached_at = self
                .last_success_display
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            let warning = format!("{base_warning}; using cached Docker metadata from {cached_at}");
            let changed = self.last_warning.as_deref() != Some(warning.as_str());
            self.last_warning = Some(warning.clone());
            DockerRefreshNotice::Stale { warning, changed }
        } else {
            let warning = base_warning;
            let changed = self.last_warning.as_deref() != Some(warning.as_str());
            self.last_warning = Some(warning.clone());
            self.snapshot = fetched;
            self.stale = false;
            DockerRefreshNotice::Unavailable { warning, changed }
        }
    }
}

fn format_seconds(duration: Duration) -> String {
    let seconds = duration.as_secs_f64();
    if (seconds - seconds.round()).abs() < 0.0001 {
        format!("{}s", seconds.round() as u64)
    } else {
        format!("{seconds:.1}s")
    }
}

fn now_time() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

pub fn run_watch(config: &WatchConfig) -> Result<(), AppError> {
    if config.interval.is_zero() {
        return Err(AppError::message(
            "--interval must be greater than 0 seconds",
        ));
    }
    if config.docker && config.docker_interval.is_zero() {
        return Err(AppError::message(
            "--docker-interval must be greater than 0 seconds",
        ));
    }
    if config.iterations == Some(0) {
        return Err(AppError::message("--iterations must be at least 1"));
    }

    let _guard = InterruptGuard::install()?;

    let mut docker_cache = if config.docker {
        let now = now_time();
        let initial = docker::collect_docker_snapshot(config.docker_context.as_deref());
        if initial.status != DockerStatus::Running {
            if let Some(warning) = initial.warning.as_deref() {
                eprintln!("Docker: {warning}");
            }
        }
        Some(DockerCache::new(initial, &now))
    } else {
        None
    };
    let mut last_docker_refresh = Instant::now();

    let docker_description = match (config.docker, config.docker_context.as_deref()) {
        (true, Some(context)) => format!(
            "Docker enabled (context {context}, refresh every {})",
            format_seconds(config.docker_interval)
        ),
        (true, None) => format!(
            "Docker enabled (refresh every {})",
            format_seconds(config.docker_interval)
        ),
        (false, _) => "Docker disabled".to_string(),
    };
    eprintln!(
        "PortScope watch: protocol {}, polling every {}, {}. Press Ctrl+C to stop.",
        config.protocol.label(),
        format_seconds(config.interval),
        docker_description
    );

    let mut previous_documents: Option<Vec<PortDocument>> = None;
    let mut tick: u64 = 0;
    let mut next_tick = Instant::now();

    loop {
        if console::interrupted() {
            eprintln!("Watch stopped.");
            return Ok(());
        }

        if let Some(cache) = docker_cache.as_mut() {
            if last_docker_refresh.elapsed() >= config.docker_interval {
                let now = now_time();
                let fetched = docker::collect_docker_snapshot(config.docker_context.as_deref());
                let notice = cache.apply_refresh(fetched, &now);
                report_docker_notice(&notice, &now);
                last_docker_refresh = Instant::now();
            }
        }

        let docker_snapshot = docker_cache
            .as_ref()
            .map(|cache| cache.snapshot().clone())
            .unwrap_or_else(DockerSnapshot::disabled);
        let scan = scanner::scan_with_docker_snapshot(docker_snapshot)?;
        let occupied: Vec<&PortEntry> = scanner::filter_occupied(&scan, config.protocol, false);
        let documents: Vec<PortDocument> = occupied
            .iter()
            .map(|entry| schema::port_document(entry, &scan.interfaces))
            .collect();
        let timestamp = now_time();

        match previous_documents.as_ref() {
            None => {
                let endpoints = group_documents(&documents).len();
                eprintln!(
                    "[{timestamp}] baseline: {endpoints} occupied endpoint(s); waiting for changes"
                );
            }
            Some(previous) => {
                let events = classify_events(previous, &documents);
                for event in &events {
                    println!("{}", format_watch_event(&timestamp, event));
                }
                if !events.is_empty() {
                    let _ = io::stdout().flush();
                }
            }
        }
        previous_documents = Some(documents);
        tick += 1;

        if config.iterations.is_some_and(|limit| tick >= limit) {
            return Ok(());
        }

        next_tick += config.interval;
        let now = Instant::now();
        let wait = next_tick.saturating_duration_since(now);
        if wait > Duration::from_millis(1) {
            if sleep_interruptible(wait) {
                eprintln!("Watch stopped.");
                return Ok(());
            }
        } else {
            next_tick = Instant::now();
        }
    }
}

fn report_docker_notice(notice: &DockerRefreshNotice, timestamp: &str) {
    match notice {
        DockerRefreshNotice::Updated { recovered } => {
            if *recovered {
                eprintln!(
                    "[{timestamp}] Docker refresh succeeded; cached metadata is current again."
                );
            }
        }
        DockerRefreshNotice::Stale { warning, changed } => {
            if *changed {
                eprintln!("[{timestamp}] DOCKER CACHE STALE: {warning}");
            }
        }
        DockerRefreshNotice::Unavailable { warning, changed } => {
            if *changed {
                eprintln!("[{timestamp}] Docker unavailable: {warning}");
            }
        }
    }
}

fn sleep_interruptible(duration: Duration) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if console::interrupted() {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return console::interrupted();
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

struct InterruptGuard {
    #[cfg(windows)]
    installed: bool,
}

impl InterruptGuard {
    fn install() -> Result<Self, AppError> {
        #[cfg(windows)]
        {
            let installed = console::install();
            Ok(Self { installed })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if self.installed {
                console::uninstall();
            }
        }
    }
}

#[cfg(windows)]
mod console {
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler,
    };

    static INTERRUPTED: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn ctrl_handler(ctrl_type: u32) -> i32 {
        if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
            INTERRUPTED.store(true, Ordering::SeqCst);
            1
        } else {
            0
        }
    }

    pub fn install() -> bool {
        INTERRUPTED.store(false, Ordering::SeqCst);
        // SAFETY: `ctrl_handler` is an `extern "system"` function with the
        // PHANDLER_ROUTINE signature expected by SetConsoleCtrlHandler; the
        // call only registers a process-wide handler pointer and performs no
        // pointer dereferences.
        unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), 1) != 0 }
    }

    pub fn uninstall() {
        // SAFETY: Removes the same `ctrl_handler` pointer registered by
        // `install`; passing a valid handler pointer and FALSE is the
        // documented way to unregister a console control handler.
        unsafe {
            SetConsoleCtrlHandler(Some(ctrl_handler), 0);
        }
    }

    pub fn interrupted() -> bool {
        INTERRUPTED.load(Ordering::SeqCst)
    }
}

#[cfg(not(windows))]
mod console {
    pub fn interrupted() -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Protocol;
    use crate::schema::{DockerMappingDocument, ProcessDocument};

    #[allow(clippy::too_many_arguments)]
    fn doc(
        protocol: &str,
        address: &str,
        port: u16,
        state: &str,
        source: &str,
        pid: Option<u32>,
        process: Option<&str>,
        mappings: Vec<DockerMappingDocument>,
    ) -> PortDocument {
        PortDocument {
            protocol: protocol.to_string(),
            address_family: if address.contains(':') {
                "ipv6"
            } else {
                "ipv4"
            }
            .to_string(),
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
                name: process.map(str::to_string),
                executable_path: process.map(|name| format!(r"C:\apps\{name}.exe")),
            }),
            docker_mappings: mappings,
        }
    }

    fn mapping(
        container: &str,
        image: &str,
        host_port: u16,
        status: &str,
    ) -> DockerMappingDocument {
        DockerMappingDocument {
            context: Some("desktop-linux".to_string()),
            container_name: container.to_string(),
            container_id: format!("{container}0123456789abcdef0123456789abcdef"),
            image: image.to_string(),
            container_status: Some(status.to_string()),
            container_ip: Some("172.18.0.2".to_string()),
            compose_project: Some("app".to_string()),
            compose_service: Some(container.to_string()),
            compose_working_dir: None,
            host_ip: "0.0.0.0".to_string(),
            host_port,
            container_port: 80,
            protocol: "tcp".to_string(),
        }
    }

    fn kinds(events: &[WatchEvent]) -> Vec<WatchEventKind> {
        events.iter().map(|event| event.kind).collect()
    }

    #[test]
    fn classifies_new_and_released_ports() {
        let before = vec![doc(
            "tcp",
            "127.0.0.1",
            3000,
            "LISTENING",
            "windows",
            Some(1),
            Some("a"),
            vec![],
        )];
        let after = vec![doc(
            "tcp",
            "127.0.0.1",
            4000,
            "LISTENING",
            "windows",
            Some(2),
            Some("b"),
            vec![],
        )];
        let events = classify_events(&before, &after);
        assert_eq!(
            kinds(&events),
            vec![WatchEventKind::PortAdded, WatchEventKind::PortReleased]
        );
        assert_eq!(events[0].endpoint.local_port, 4000);
        assert_eq!(events[1].endpoint.local_port, 3000);
        let line = format_watch_event("12:30:15", &events[0]);
        assert!(line.starts_with("[12:30:15] NEW PORT DETECTED TCP 127.0.0.1:4000"));
        assert!(line.contains("b"));
        let released = format_watch_event("12:30:15", &events[1]);
        assert!(released.contains("PORT RELEASED TCP 127.0.0.1:3000"));
    }

    #[test]
    fn classifies_process_ownership_changes_without_added_or_released_events() {
        let before = vec![doc(
            "tcp",
            "0.0.0.0",
            8080,
            "LISTENING",
            "windows",
            Some(100),
            Some("python"),
            vec![],
        )];
        let after = vec![doc(
            "tcp",
            "0.0.0.0",
            8080,
            "LISTENING",
            "windows",
            Some(200),
            Some("python"),
            vec![],
        )];
        let events = classify_events(&before, &after);
        assert_eq!(kinds(&events), vec![WatchEventKind::ProcessChanged]);
        assert!(events[0].detail.contains("pid 100"));
        assert!(events[0].detail.contains("pid 200"));
    }

    #[test]
    fn classifies_docker_mapping_and_metadata_changes() {
        let before = vec![doc(
            "tcp",
            "0.0.0.0",
            8080,
            "LISTENING",
            "windows",
            Some(10),
            Some("docker"),
            vec![mapping("web", "nginx:1", 8080, "Up 1 minute")],
        )];
        let mut after_port = before[0].clone();
        after_port.docker_mappings[0].image = "nginx:2".to_string();
        let mut added = after_port.clone();
        added
            .docker_mappings
            .push(mapping("api", "api:1", 8080, "Up 1 second"));
        let events = classify_events(&before, &[added]);
        assert!(kinds(&events).contains(&WatchEventKind::DockerMetadataChanged));
        assert!(kinds(&events).contains(&WatchEventKind::DockerMappingAdded));

        let mut removed_port = before[0].clone();
        removed_port.docker_mappings.clear();
        let events = classify_events(&before, &[removed_port]);
        assert_eq!(kinds(&events), vec![WatchEventKind::DockerMappingRemoved]);

        let events = classify_events(&before, &[after_port]);
        assert_eq!(kinds(&events), vec![WatchEventKind::DockerMetadataChanged]);
        let line = format_watch_event("00:00:01", &events[0]);
        assert!(line.contains("DOCKER METADATA CHANGED"));
        assert!(line.contains("nginx:1"));
        assert!(line.contains("nginx:2"));
    }

    #[test]
    fn docker_only_new_endpoint_emits_port_and_mapping_added() {
        let after = vec![doc(
            "tcp",
            "0.0.0.0",
            5432,
            "PUBLISHED",
            "docker",
            None,
            None,
            vec![mapping("db", "postgres:16", 5432, "Up 3 minutes")],
        )];
        let events = classify_events(&[], &after);
        assert_eq!(
            kinds(&events),
            vec![
                WatchEventKind::PortAdded,
                WatchEventKind::DockerMappingAdded
            ]
        );
        let released = classify_events(&after, &[]);
        assert_eq!(
            kinds(&released),
            vec![
                WatchEventKind::PortReleased,
                WatchEventKind::DockerMappingRemoved
            ]
        );
    }

    #[test]
    fn docker_cache_retains_previous_snapshot_and_marks_stale_on_failure() {
        let initial = DockerSnapshot::running(Some("desktop-linux".to_string()), vec![]);
        let mut cache = DockerCache::new(initial, "12:00:00");
        assert!(!cache.is_stale());
        assert_eq!(cache.last_success_display(), Some("12:00:00"));

        let failed = DockerSnapshot::unavailable(
            Some("desktop-linux".to_string()),
            "Docker daemon did not respond",
        );
        let notice = cache.apply_refresh(failed.clone(), "12:00:15");
        assert_eq!(
            notice,
            DockerRefreshNotice::Stale {
                warning:
                    "Docker daemon did not respond; using cached Docker metadata from 12:00:00"
                        .to_string(),
                changed: true
            }
        );
        assert!(cache.is_stale());
        assert_eq!(cache.snapshot().status, DockerStatus::Running);
        assert_eq!(cache.last_success_display(), Some("12:00:00"));

        let duplicate = cache.apply_refresh(failed, "12:00:30");
        assert!(matches!(
            duplicate,
            DockerRefreshNotice::Stale { changed: false, .. }
        ));

        let recovered = DockerSnapshot::running(Some("desktop-linux".to_string()), vec![]);
        let notice = cache.apply_refresh(recovered, "12:00:45");
        assert_eq!(notice, DockerRefreshNotice::Updated { recovered: true });
        assert!(!cache.is_stale());
        assert_eq!(cache.last_success_display(), Some("12:00:45"));
    }

    #[test]
    fn docker_cache_without_prior_success_reports_unavailable_once() {
        let unavailable = DockerSnapshot::unavailable(None, "docker CLI not found");
        let mut cache = DockerCache::new(unavailable.clone(), "12:00:00");
        assert!(!cache.is_stale());
        let first = cache.apply_refresh(unavailable.clone(), "12:00:15");
        assert_eq!(
            first,
            DockerRefreshNotice::Unavailable {
                warning: "docker CLI not found".to_string(),
                changed: false
            }
        );
        let changed = DockerSnapshot::unavailable(None, "Docker daemon is not running");
        let second = cache.apply_refresh(changed, "12:00:30");
        assert!(matches!(
            second,
            DockerRefreshNotice::Unavailable { changed: true, .. }
        ));
        assert!(!cache.is_stale());
        assert_eq!(cache.snapshot().status, DockerStatus::Unavailable);
    }

    #[test]
    fn protocol_filter_default_is_both_and_durations_display_cleanly() {
        let config = WatchConfig::default();
        assert_eq!(config.protocol, ProtocolFilter::Both);
        assert_eq!(format_seconds(Duration::from_secs(3)), "3s");
        assert_eq!(format_seconds(Duration::from_millis(500)), "0.5s");
        let _ = Protocol::Tcp;
    }
}
