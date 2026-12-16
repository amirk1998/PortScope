# Changelog

All notable changes to PortScope are documented in this file.

## [1.1.0] - 2026-12-16

### Added

- **Port conflict diagnostics** (`portscope check PORT [--protocol tcp|udp] [--address ADDR]`):
  - Per-protocol (TCP/UDP separate) and per-address-family (IPv4/IPv6 separate) diagnostics with `OCCUPIED`, `EXCLUDED`, `BINDABLE_AT_CHECK_TIME`, `BIND_FAILED`, and `UNKNOWN` statuses.
  - Existing Windows socket conflict analysis honoring wildcard/specific address semantics and TCP listening/bound vs UDP bound states, without confusing OS probe errors with proven conflicts.
  - Real Winsock bind probe with `IPV6_V6ONLY` for IPv6, no socket reuse options, immediate socket close, and `WSACleanup`.
  - OS error reporting, likely-cause analysis, cross-family non-conflict notes, and point-in-time caveats.
  - Alternatives chosen only from nearby candidates that were actually probed successfully (up to 3), skipping conflicting/excluded candidates and never recommending an unverified port.
  - Output sections: `PORT DIAGNOSTICS`, `RESULT`, `CONFLICT DETAILS`, `ANALYSIS`, `RECOMMENDATION`.
- **Windows excluded/reserved port ranges** (`portscope reserved [--protocol tcp|udp]`):
  - IPv4 and IPv6 TCP/UDP queries via explicit-argument `netsh interface ipv4|ipv6 show excludedportrange protocol=tcp|udp` with 4-second timeouts and per-query error capture.
  - Numeric-row parsing independent of localized headings; trailing `*` rows marked `administered`; duplicate ranges removed; sorted output.
  - Dynamic/ephemeral port ranges kept separate from excluded ranges.
  - Integration into `check` while presenting OS exclusion facts, socket conflicts, and probe results separately; `EXCLUDED` only when Windows exclusion data and probe failure support it.
- **Advanced Docker inspection** (`portscope docker [--context NAME]`):
  - Published mappings and mapping details: container name/full ID/image/status, host IP/port, container IP, container port/protocol, context, Compose project/service/working directory.
  - Explicit listing of containers, including containers with no published ports; known-absent metadata distinguished from unavailable metadata.
  - Single `docker ps --no-trunc --format {{json .}} --filter status=running` query plus batched `docker inspect` (40 IDs per command) instead of per-container inspection, with explicit argument arrays, no shell interpolation, and timeouts.
  - `--context NAME` forwarded to individual Docker CLI calls only; global Docker context is never switched or modified.
  - Separate presentation of Docker Engine mappings and Windows socket ownership; no invented process ownership for Docker-only entries.
- **Watch mode** (`portscope watch [--interval 3] [--protocol tcp] [--docker] [--docker-interval 15] [--iterations N]`):
  - Append-only change events: new/released ports, process, TCP state, source, interface, Docker mapping added/removed, Docker metadata, container association, and general changes.
  - Separate Docker refresh cadence with cached Docker metadata reused between refreshes and stale-cache notices when a refresh fails after an earlier success.
  - Status, baseline, and Docker cache notices on stderr; change events on stdout.
  - Graceful console Ctrl+C flag handling and an `--iterations` option for scripts/tests.
- **JSON export** (`portscope export --format json`):
  - Versioned canonical JSON schema `schema_version: "1.0"`, valid UTF-8, pretty-printed with trailing newline, explicit nulls, UTC timestamps, lowercase protocol/family tokens.
  - Shared document model across JSON export, snapshots, and diffs (diff uses `document_type: "diff"`).
  - `--scope free` JSON export and `--detail detailed` implicit `--all-states` support; no ANSI/warnings/status text inside JSON.
- **Snapshots and diffs** (`portscope snapshot save|list|show`, `portscope diff BEFORE AFTER [--json]`):
  - Default storage `%LOCALAPPDATA%\PortScope\snapshots\`, `--snapshot-dir DIR`, and `--output` custom file/directory support.
  - Validated snapshot names (ASCII letters/digits/`.`, `_`, `-`; reserved Windows device names rejected) and exclusive create-new file creation so existing snapshots are never overwritten silently.
  - Snapshot listing reports corrupt/invalid JSON files without failing the listing; missing/invalid show/diff references produce clear errors.
  - Snapshot content: timestamp, hostname, OS, occupied ports, Docker containers/mappings, excluded ranges and query errors, network interfaces, filter context.
  - Semantic diff keyed by `(protocol, address_family, local_address, local_port)` with duplicate-entry grouping, process/ownership/info changes, Docker mapping additions/removals/metadata/association changes, excluded range additions/removals, compatibility warnings, terminal output, and structured `--json` output.
- **Filtering, search, and profiles**:
  - Filters on `occupied`: protocol, Docker association, port, port range, address, family, process, PID, container, image, Compose project/service, interface, TCP state, combinable with AND semantics.
  - `portscope search QUERY` case-insensitive multi-word AND search across endpoint, process, interface, and Docker fields.
  - Built-in profiles `development`, `databases`, `docker`, `backend`, `frontend`; `portscope profile list|show NAME`, `portscope profile NAME [--protocol] [--detailed]`.
  - Read-only TOML profile config from `%APPDATA%\PortScope\config.toml` or `--config PATH`; missing default config falls back to built-ins; explicit missing/malformed config errors; user profiles override built-ins in memory only; config is never written by PortScope.
- **Network interface awareness** (`portscope interfaces`):
  - `GetAdaptersAddresses` enumeration with friendly name, alias/description, index, operational status, IPv4 and IPv6 addresses.
  - `interface_scope` classification (`wildcard`, `interface`, `loopback`, `unknown`) integrated into detailed inspection, filters, diagnostics, exports, JSON, and snapshots; wildcard bindings are never assigned to a single interface.
- **Documentation and examples**:
  - Rewritten `README.md` for 1.1.0 covering all commands, JSON schema with representative sample, profiles/config, snapshots/diff, interfaces, permissions/limitations, validation, and troubleshooting.
  - Added `CHANGELOG.md`, `config/profiles.example.toml`, `examples/snapshots/snapshot-before.json`, `examples/snapshots/snapshot-after.json`, `examples/diff-before-after.json`, and `examples/export-detailed.json`.

### Changed

- Bumped package version to `1.1.0`.
- Docker terminal output now labels the displayed context as inspection-only (`<context> (inspection-only; the global Docker context is never changed)`).
- Expanded automated coverage to 128 unit tests and 25 CLI integration tests (153 total).
- `.gitignore` now also ignores `portscope-*.json` export outputs.

### Dependencies

- Added direct dependencies: `chrono 0.4.46` (UTC timestamps), `toml 1.0` (profile config), and `windows-sys 0.101.0` with console/IpHelper/Ndis/WinSock/ToolHelp/Registry/Threading/SystemInformation features. Existing dependencies remain `clap 4.6.10`, `csv 1.4.0`, `serde 1.0`, `serde_json 1.0.157`.

### Backward Compatibility

- All v1.0 commands (`overview` default, `occupied`, `free`, `inspect`, `export` TXT/Markdown/CSV) and existing flags continue to work with their existing export layouts.
- No intentional breaking changes. JSON export, profiles, snapshots, diff, and filters are additive; existing JSON files were not produced by v1.0.
- JSONL export is not implemented in 1.1.0.

### Validation

- `cargo fmt --all -- --check` passed.
- `cargo clippy --all-targets --all-features -- -D warnings` passed.
- `cargo test` passed: 153 tests (128 unit + 25 integration).
- `cargo build --release` passed; Windows x64 release binary verified at version `1.1.0`.
- Live validation on Windows 11 Pro 25H2 covered real socket diagnostics, excluded ranges, interfaces, Docker inspection against a running Docker daemon (global context confirmed unchanged), PowerShell redirection/exit codes, example snapshots/diff/profile config, and timing measurements.
- Not verified: interactive manual Ctrl+C in a live console, non-English Windows visual output, ARM64, remote Docker contexts, long-duration watch soak tests, and older Windows versions.

## [1.0.0]

- Initial Windows port monitoring CLI release: occupied/free inspection, process identification, Docker published-port correlation, and TXT/Markdown/CSV exports.
