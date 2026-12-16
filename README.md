# PortScope 1.1.0

**Developer port intelligence for Windows.**

PortScope is a lightweight, single-binary Rust command-line tool for answering three practical questions on a Windows workstation:

- **What is using my ports?** Socket ownership, protocol, address family, state, process, network interface, and Docker published-port correlation.
- **Why can I not use a port?** Per-protocol, per-address diagnostics combining existing socket conflicts, Windows excluded ranges, and a real Winsock bind probe.
- **What changed?** Lightweight watch mode, canonical JSON snapshots, and semantic snapshots diffs.

PortScope is CLI-first. It has no TUI, no background service, no database, and no configuration server. It does not reserve ports, change firewall rules, modify Windows exclusions, or change your Docker context.

---

## Table of Contents

1. [What PortScope Does](#what-portscope-does)
2. [Supported Platforms and Limitations](#supported-platforms-and-limitations)
3. [Installation and Building on Windows](#installation-and-building-on-windows)
4. [Basic Commands](#basic-commands)
5. [Filtering and Search](#filtering-and-search)
6. [Port Diagnostics (`check`)](#port-diagnostics-check)
7. [Windows Reserved and Excluded Ranges (`reserved`)](#windows-reserved-and-excluded-ranges-reserved)
8. [Docker Integration](#docker-integration)
9. [Network Interface Awareness](#network-interface-awareness)
10. [Watch Mode](#watch-mode)
11. [Profiles and Configuration](#profiles-and-configuration)
12. [Snapshots and Diff](#snapshots-and-diff)
13. [JSON Export and Schema](#json-export-and-schema)
14. [Permissions, Reliability, and Performance](#permissions-reliability-and-performance)
15. [Project Structure](#project-structure)
16. [Testing and Validation](#testing-and-validation)
17. [Troubleshooting](#troubleshooting)
18. [Backward Compatibility](#backward-compatibility)

---

## What PortScope Does

PortScope inspects local Windows TCP/UDP endpoints through Windows APIs and correlates them with Docker published port mappings and container metadata. All inspection is point-in-time and read-only.

| Capability | Command |
|---|---|
| Occupied TCP listening / UDP bound / Docker-published ports | `portscope occupied`, `portscope` |
| Free port range search | `portscope free --range 3000-9000` |
| Port bind diagnostics, conflict cause, probed alternatives | `portscope check PORT` |
| Full details for one local port | `portscope inspect PORT` |
| Windows excluded port ranges | `portscope reserved` |
| Windows network interfaces and addresses | `portscope interfaces` |
| Docker containers and published mappings | `portscope docker` |
| Live change monitoring (sockets + optional cached Docker metadata) | `portscope watch` |
| Cross-field search | `portscope search QUERY` |
| Profile inspection shortcuts | `portscope profile list`, `portscope profile show NAME`, `portscope profile NAME` |
| Snapshots and semantic diffs | `portscope snapshot save|list|show`, `portscope diff BEFORE AFTER` |
| TXT / Markdown / CSV / JSON export | `portscope export --format ...` |

Global options apply to every command:

| Option | Meaning |
|---|---|
| `--no-color` | Disable ANSI color. `NO_COLOR` is also honored, and piped/redirected stdout automatically has no ANSI codes. |
| `--no-docker` | Skip Docker integration entirely (no Docker CLI calls are made). |
| `--context NAME` | Docker context for this invocation only. Passed as `--context NAME` to Docker CLI calls; it never runs `docker context use` and never modifies Docker configuration. |
| `--config PATH` | Explicit TOML profile configuration file (default `%APPDATA%\PortScope\config.toml`). |
| `--snapshot-dir DIR` | Snapshot storage directory (default `%LOCALAPPDATA%\PortScope\snapshots`). |

### Output and Exit Codes

- Human-readable results and machine-readable output go to **stdout**.
- Warnings, diagnostics, watch status headers, and errors go to **stderr**.
- Exit codes: `0` success, `1` runtime error, `2` CLI usage error.
- Docker being unavailable or misconfigured is never a fatal error for normal inspection; the affected command still exits `0` and reports Docker as unavailable.
- All output is English and PowerShell redirection friendly (`portscope occupied > ports.txt`).

---

## Supported Platforms and Limitations

- **OS**: Windows 10/11 (validated on Windows 11 Pro 25H2 build 26200).
- **Architecture**: Windows x64 release binary in this package; source builds use the MSVC toolchain.
- **Rust**: edition 2024, minimum Rust 1.85 (validated with Rust/Cargo 1.99.1).
- **Docker**: optional. Supports the Docker CLI on `PATH` or the standard Docker Desktop install path, including named contexts. Docker Desktop with Linux containers is the validated configuration. WSL2-internal sockets are visible to Windows only through Docker published mappings; processes inside WSL2 that do not publish via Docker are not individually owned by a Windows PID.
- **Not implemented**: TUI, background agents/services, port reservation, firewall or exclusion modification, JSONL exports (deferred), non-Windows platforms.

See [Permissions, Reliability, and Performance](#permissions-reliability-and-performance) and [Troubleshooting](#troubleshooting) for behavioral limits.

---

## Installation and Building on Windows

### Requirements

- Windows x64
- [Rust toolchain](https://rustup.rs/) with the `x86_64-pc-windows-msvc` target (Rust 1.85 or newer)
- Visual Studio Build Tools (MSVC linker and Windows SDK)
- Optional: Docker CLI for Docker features

### Build from Source (PowerShell)

```powershell
cd portscope
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release
.\target\release\portscope.exe --version
```

Expected version output: `portscope 1.1.0`.

### Provided Scripts

```powershell
# Runs formatting check, clippy, tests, release build, and verifies the binary
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1

# Copies the release binary into a per-user install directory
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

### Run Without Installing

```powershell
.\target\release\portscope.exe occupied
```

Diagnostic probes (`check`) may require an elevated (Administrator) terminal for full TCP bind-probe coverage. See [Permissions, Reliability, and Performance](#permissions-reliability-and-performance).

---

## Basic Commands

### Overview and Occupied Ports

```powershell
portscope
portscope occupied
portscope occupied --protocol tcp --detailed
portscope occupied --protocol udp
portscope occupied --docker
portscope inspect 5432 --detailed
```

- `occupied` shows TCP listeners, UDP bindings, and Docker-published mappings. `--detailed` includes all TCP states, remote endpoints, process paths, interface details, and Docker correlation.
- `inspect PORT` shows all known details for one local port.

### Free Port Range Search

```powershell
portscope free --range 3000-9000
portscope free --range 3000-9000 --protocol both
portscope free --protocol tcp --range 5432 --no-docker
```

- Default range: `1024-65535`; default protocol for `free`: `tcp`.
- Reports ranges that are **not currently bound at snapshot time**. Like every port scan, this is point-in-time information and is not a reservation or a guarantee.

### Export

```powershell
portscope export --format md --detail detailed --output ports.md
portscope export --format txt --detail minimal --output ports.txt
portscope export --format csv --detail detailed --output ports.csv
portscope export --format json --detail detailed --output ports.json
portscope export --format json --scope free --range 3000-9000 --output free.json
```

Supported formats: `txt`, `md` (alias `markdown`), `csv`, `json`. Defaults: `--format md`, `--detail minimal`, `--scope occupied`. If `--output` names an existing directory, a timestamped filename is generated. JSON exports are described in [JSON Export and Schema](#json-export-and-schema). Existing TXT/Markdown/CSV layouts remain compatible with v1.0.

---

## Filtering and Search

### Filters on `occupied`

All filters combine with logical AND. Text matching is case-insensitive unless noted.

| Option | Matches |
|---|---|
| `--protocol tcp|udp|both` (alias `--proto`) | Protocol |
| `--port PORT` | Exact local port |
| `--port-range START-END` | Local port inside inclusive range |
| `--address ADDRESS` | Exact local IP address, or fallback substring on endpoint text |
| `--family ipv4|ipv6` | Address family |
| `--process NAME` | Process name or executable path substring |
| `--pid PID` | Exact process ID |
| `--docker` | Only entries associated with at least one Docker port mapping |
| `--container NAME` | Docker container name or container ID (including short ID) substring |
| `--image IMAGE` | Docker image substring |
| `--compose-project NAME` (alias `--project`) | Docker Compose project substring |
| `--compose-service NAME` (alias `--service`) | Docker Compose service substring |
| `--interface NAME` | Local IP belongs to an adapter whose name or alias contains the text. Wildcard sockets (`0.0.0.0`, `::`) never match an interface filter. |
| `--state STATE` | TCP state substring (for example `listening`) |

Empty filter values, out-of-range ports, and malformed ranges are rejected with a clear error.

```powershell
portscope occupied --protocol tcp --process postgres.exe --detailed
portscope occupied --docker --compose-project shop
portscope occupied --family ipv4 --port-range 8000-9000 --state listening
portscope occupied --interface "Wi-Fi" --address 192.168.1.11
```

### Search

```powershell
portscope search postgres
portscope search "nginx 8080" --detailed
portscope search shop-api
portscope search loopback --protocol tcp
```

`search QUERY` splits the query into words; every word must match at least one indexed field, case-insensitively. Indexed fields include protocol, address family, local/remote endpoint and IP/port, TCP state, source, interface name/alias/status (plus `loopback`/`wildcard` descriptors), PID, process name and executable path, and Docker container name/ID/short ID/image/Compose project/service/working directory/status/IP/mapping context. Search supports `--protocol` and `--detailed` (plus global options).

---

## Port Diagnostics (`check`)

```powershell
portscope check 3000
portscope check 5432 --protocol tcp
portscope check 5432 --protocol tcp --address 127.0.0.1
portscope check 8080 --protocol udp --address 0.0.0.0
portscope check 5432 --proto tcp --address ::1
```

- Ports must be 1-65535. Default protocol: `both` (TCP and UDP checked separately). Default address: unspecified, which checks wildcard `0.0.0.0` for IPv4 and `::` for IPv6 independently, not a merged result.
- `--protocol`/`--proto` accepts `tcp` or `udp`; IPv4 and IPv6 are always evaluated separately.
- Output sections: `PORT DIAGNOSTICS`, `RESULT`, `CONFLICT DETAILS`, `ANALYSIS`, `RECOMMENDATION`.

### Statuses

| Status | Meaning |
|---|---|
| `OCCUPIED` | A proven existing Windows socket conflict exists for the requested protocol, family, and address, or the bind probe failed with `WSAEADDRINUSE` (10048). A successful conflict analysis is not overridden by an inconclusive probe error (for example `WSAEACCES`). |
| `EXCLUDED` | No existing socket conflict was found, the bind probe failed with `WSAEACCES` (10013), and Windows-reported excluded-range information covers the port. |
| `BINDABLE_AT_CHECK_TIME` | The bind probe succeeded right now. The socket is closed immediately; the port is not reserved. |
| `BIND_FAILED` | A bind error such as `WSAEACCES` without a covering excluded range or `WSAEADDRNOTAVAIL` (address not available on this host). This is an OS/binding restriction, **not** a proven port conflict. |
| `UNKNOWN` | Probe unsupported/unavailable or an uninterpretable OS error without a proven conflict. Never reported as occupied by assumption. |

When several diagnostics apply (for example TCP and UDP, or IPv4 and IPv6), the overall status is the highest severity: `OCCUPIED` > `EXCLUDED` > `BIND_FAILED` > `UNKNOWN` > `BINDABLE_AT_CHECK_TIME`.

### How Diagnostics Are Produced

1. **Socket conflict analysis** (Windows socket table): same protocol, same address family, and address semantics:
   - TCP states treated as bound: `LISTENING` and `BOUND`. UDP: `BOUND`.
   - Wildcard socket covers any specific address of the same family; a requested wildcard conflicts with any existing socket of the same family; two specific addresses conflict only when equal.
   - Docker-only published entries do not invent Windows process ownership, but are shown as related Docker mappings and considered where applicable.
   - IPv4 and IPv6 are separate: an IPv4 wildcard does not conflict with an IPv6 request, and vice versa. Cross-family information is reported as a non-conflict note.
2. **Windows excluded-range facts** for the requested protocol, collected separately and shown separately.
3. **Bind probe**: Winsock `socket` + `bind`, IPv6 sockets set `IPV6_V6ONLY`, no socket reuse options, `closesocket` immediately after the probe, then `WSACleanup`. The probe does not listen and never leaves a socket open.

Classification rules:

- Probe bound → `BINDABLE_AT_CHECK_TIME` (even if the port lies in a reported excluded range; the range remains a reported diagnostic fact).
- Existing conflict found → `OCCUPIED` (proven conflict, regardless of probe error such as `WSAEACCES`).
- Probe `WSAEADDRINUSE` → `OCCUPIED`.
- Probe `WSAEACCES` with a covering excluded range → `EXCLUDED`.
- Probe `WSAEACCES` without a covering excluded range → `BIND_FAILED` ("access restriction, not a proven conflict").
- Probe `WSAEADDRNOTAVAIL` → `BIND_FAILED`; unsupported family/protocol → `UNKNOWN`; other errors without a proven conflict → `BIND_FAILED` or `UNKNOWN` as appropriate (the exact OS error code and message are printed).

### Alternatives

When diagnostics fail, PortScope probes nearby candidates above the requested port (up to 64 candidates, at most 3 recommendations). Candidates inside excluded ranges or already conflicting are skipped without probing. Only ports that actually returned a successful bind probe are listed, labeled `BINDABLE_AT_CHECK_TIME (probed ...; not reserved)`. If none are found, PortScope says so explicitly and recommends no unverified port.

### Example (real Windows 11 output, abbreviated)

`portscope check 50000 --protocol tcp --address 127.0.0.1 --no-docker`:

```text
PORT DIAGNOSTICS
----------------
Port              : 50000
Protocols checked : TCP
Requested address : 127.0.0.1
Overall status    : BINDABLE_AT_CHECK_TIME

[1] TCP 50000 on 127.0.0.1 (IPv4)
  Status                 : BINDABLE_AT_CHECK_TIME
  Bind probe             : bind probe succeeded; probe socket closed immediately
  Windows excluded range : IPv4 TCP excluded range 50000-50059 (administered/statically reserved, 60 port(s))
  Likely cause           : The bind probe succeeded even though Windows reports an excluded range for this port; excluded ranges are diagnostic facts and do not guarantee unavailability for every socket configuration.
```

This real example illustrates why exclusion and probe results are presented separately and why PortScope does not claim that every excluded port is impossible to bind in every socket configuration.

`portscope check 5432 --protocol tcp --address 127.0.0.1 --no-docker` (abbreviated):

```text
[1] TCP 5432 on 127.0.0.1 (IPv4)
  Status                 : OCCUPIED
  Status detail          : existing socket conflicts with the requested bind
  Bind probe             : bind probe failed with Winsock error 10013 (access denied or port blocked by policy/exclusion); probe socket closed
  Windows excluded range : not covered by a reported Windows excluded range
  OS error               : Winsock error 10013: access denied or port blocked by policy/exclusion
  Likely cause           : Existing TCP socket 0.0.0.0:5432 is owned by postgres.exe; existing wildcard socket covers the requested specific address.
...
RECOMMENDATION
  Alternatives below were actually probed at ... and are not reservations:
    - TCP 5434 on 127.0.0.1 : BINDABLE_AT_CHECK_TIME (probed ...; not reserved)
```

Note the probe returned `WSAEACCES` yet the status is `OCCUPIED` because a real wildcard socket owned by `postgres.exe` was proven to cover the request. `check` always prints the point-in-time caveat: a successful bind probe does not reserve the port.

---

## Windows Reserved and Excluded Ranges (`reserved`)

```powershell
portscope reserved
portscope reserved --protocol tcp
portscope reserved --protocol udp
```

PortScope queries Windows directly with explicit-argument, non-shell commands:

```text
netsh interface ipv4 show excludedportrange protocol=tcp
netsh interface ipv4 show excludedportrange protocol=udp
netsh interface ipv6 show excludedportrange protocol=tcp
netsh interface ipv6 show excludedportrange protocol=udp
```

- Each query has a 4-second timeout; processes are killed on timeout.
- Parsing uses numeric range rows (start, end, optional trailing `*`) rather than localized headings, so non-English Windows display languages do not break row recognition.
- Rows ending in `*` are marked `administered = true` (statically administered reservations); other reported rows are shown with `administered = false`.
- Duplicate ranges are removed and ranges are sorted.
- Failures are preserved per family/protocol in `excluded_query_errors` in JSON and printed as query errors; partial results are still shown.
- Default: all four IPv4/IPv6 × TCP/UDP queries. `--protocol tcp|udp` limits protocol (both families still queried).

Important distinctions:

- **Dynamic/ephemeral client port ranges** (`netsh ... show dynamicportrange`) are a separate concept. PortScope does not query or list them as excluded ranges.
- The `reserved` command lists OS exclusion facts only. It does not scan sockets or run bind probes; outputs explicitly direct you to `occupied` and `check`.
- `check` reports Windows exclusion facts and actual probe results separately. A port is classified `EXCLUDED` only when Windows reports a covering excluded range **and** the bind probe fails with `WSAEACCES` **and** no existing conflict is proven. Exclusion is never treated as an absolute guarantee across every socket configuration.

Example excerpt from Windows 11 validation:

```text
IPV4 TCP EXCLUDED RANGES
RANGE        PORTS  ADMINISTERED
5985             1  no
28385            1  no
28390            1  no
47001            1  no
50000-50059     60  yes
...
SUMMARY
  Total excluded ranges : 10 range(s), 128 port(s)
  Query errors          : 0
```

---

## Docker Integration

```powershell
portscope docker
portscope docker --context desktop-linux
portscope --context desktop-linux occupied --docker --detailed
portscope export --format json --detail detailed --docker --output ports.json
```

The `docker` command displays:

- Docker status (`running`, `unavailable`, `disabled`), context, warning state, metadata-inspection state.
- Published port mappings: host IP, protocol, host port, container, container port, Compose service, image, context.
- Mapping details: container full ID, image, container status, container IP, Compose project/service/working directory, context.
- Containers, including containers with **no published ports**; network names and container IPs.
- Summary counts. Docker mapping information is explicitly presented as Docker Engine data separate from Windows socket ownership.

### Container Metadata

- Container ID: full ID (`--no-trunc`).
- Container name, image, status (`Up 12 minutes`).
- Host IP and host port, container port and protocol, context.
- Container IP when accessible; Compose project, service, and working directory when labels exist.
- Known-absent versus unavailable: when metadata inspection fails, PortScope reports "failed or not available - container IP/Compose metadata is unavailable, not known absent" instead of pretending fields are absent. A missing Compose label on a successfully inspected container is genuinely absent (`null`).
- PortScope never invents process ownership for Docker-published ports. Mappings with no corresponding Windows socket entry appear as source `docker`, state `PUBLISHED`, with `process: null`.

### How Docker Is Queried

- Binary lookup: `docker.exe` on `PATH`, then `%ProgramFiles%\Docker\Docker\resources\bin\docker.exe`.
- All invocations use explicit argument arrays, no shell interpolation, and timeouts:
  - Active context display (only when `--context` is not given): `docker context show`, 2-second timeout.
  - Container/mapping list: `docker [--context NAME] ps --no-trunc --format "{{json .}}" --filter status=running`, 4-second timeout.
  - Metadata enrichment: batched `docker [--context NAME] inspect --type container --format ... <ids...>` in chunks of up to 40 container IDs, 4 seconds per command. PortScope does **not** spawn one inspect per container.
- Context selection: `--context NAME` is added as `--context NAME` to individual Docker CLI calls for that invocation only. PortScope never executes `docker context use` and never edits Docker configuration, so your global context (for example from `DOCKER_CONTEXT`) stays unchanged. The `docker` output labels the context as inspection-only.
- Failure handling: if Docker CLI is missing or the daemon is unreachable, PortScope reports `Unavailable` with the warning and exits `0`; normal Windows port inspection continues unaffected. If the initial `ps` succeeds but batched metadata inspection fails, mappings remain available and `Metadata inspection` reports failure.
- No Docker queries are made when `--no-docker` is set, and commands other than `docker`, `watch --docker`, or inspection/export commands that need Docker data do not query Docker. In `watch`, Docker is queried only when `--docker` is enabled, at a separate slower interval.

---

## Network Interface Awareness

```powershell
portscope interfaces
```

Interfaces are enumerated through the Windows IP Helper API (`GetAdaptersAddresses`, `AF_UNSPEC`, skipping anycast/multicast/DNS server entries), not by scraping localized command output. For each adapter PortScope reports:

- `name` (friendly name, e.g. `Wi-Fi`), `alias` (adapter description), `index` (IPv4 if index, falling back to IPv6 if index)
- `status` and `is_up`, mapped from `OperStatus` (`up`, `down`, `testing`, `unknown`, `dormant`, `not_present`, `lower_layer_down`)
- `ipv4_addresses` and `ipv6_addresses`

Endpoint address-interface relations use a fourth `interface_scope` field in detailed terminal output, exports, JSON, and snapshots:

| `interface_scope` | Meaning |
|---|---|
| `wildcard` | Unspecified bind address (`0.0.0.0` or `::`). It is never assigned to a single interface; `interface` is `null`, and `--interface` filters never match it. |
| `interface` | The local IP matches a unicast address of an enumerated adapter; `interface` is that adapter's friendly name. Loopback addresses are reported as the loopback adapter when Windows enumerates it. |
| `loopback` | A loopback address that does not match an enumerated adapter (for example an environment where no loopback adapter entry is returned). |
| `unknown` | Address not matching any enumerated adapter and not loopback/unspecified. |

Interface information is included in detailed inspection, `occupied --detailed`, exports, snapshots, JSON, and diagnostics (`check` shows an interface line for conflicting sockets). LAN versus loopback versus wildcard distinction is explicit rather than inferred from one adapter.

---

## Watch Mode

```powershell
portscope watch
portscope watch --interval 3 --protocol tcp
portscope watch --protocol both --docker --docker-interval 15
portscope watch --interval 0.5 --protocol tcp --no-docker --iterations 5
```

| Option | Meaning |
|---|---|
| `--interval SECONDS` | Socket polling interval, default `3` (positive number, fractions allowed). |
| `--protocol tcp|udp|both` | Socket protocol filter, default `both`. |
| `--docker` | Enable Docker published mappings/metadata tracking. Off by default. |
| `--docker-interval SECONDS` | Docker refresh interval, default `15`, used with `--docker`; validated as positive. |
| `--iterations N` | Stop after `N` cycles including the baseline (useful for scripts/tests). |

Behavior:

- **No TUI, no full-screen redraw.** The stream is append-only: events only when something changes. Docker cache warning/recovery notices go to stderr.
- First cycle is the baseline, announced on stderr (`baseline: N occupied endpoint(s); waiting for changes`). Subsequent cycles compare endpoints and their attributes.
- Event labels: `NEW PORT DETECTED`, `PORT RELEASED`, `PROCESS CHANGED`, `PORT STATE CHANGED`, `PORT SOURCE CHANGED`, `INTERFACE CHANGED`, `DOCKER MAPPING ADDED`, `DOCKER MAPPING REMOVED`, `DOCKER METADATA CHANGED`, `CONTAINER ASSOCIATION CHANGED`, `PORT CHANGED`. Each event is printed to stdout as `[HH:MM:SS] LABEL ENDPOINT - detail`.
- **Docker cadence**: sockets are scanned each `--interval`; Docker is queried once for the baseline and then only when `--docker-interval` has elapsed. Between refreshes, scans reuse the cached Docker snapshot (no Docker CLI calls per tick). If a later Docker refresh fails, PortScope keeps the last successful metadata and emits a `DOCKER CACHE STALE` notice with the age/timestamp of the cached data; when refresh succeeds again a recovery notice is printed. If Docker was never available, a notice is printed and watch continues.
- **Ctrl+C**: a Windows console control handler sets an atomic flag checked between sleeps, so the loop stops at the next interval boundary and prints `Watch stopped.` on stderr without a stack trace.
- Stream separation: change events are stdout; header, baseline, cache notices, and stop message are stderr.

---

## Profiles and Configuration

Profiles are named inspection shortcuts selecting ports and optional view preferences. They **never reserve ports** and **never modify Windows exclusions, firewall rules, or socket state**. They are often used with `--docker --context ...` or `--no-docker`; they do not change Docker context or any system configuration.

### Built-in Profiles

Always available unless overridden in memory by a user profile with the same name:

| Name | Protocol | Ports | Description |
|---|---|---|---|
| `development` | TCP | 3000, 3001, 4200, 5000, 5173, 8000-8001, 8080-8081, 8443, 9000 | Local dev servers and web tooling |
| `databases` | TCP | 1433, 1521, 3306, 5432-5433, 6379-6380, 8086, 9042, 9200, 9300, 11211, 27017-27018 | Database, cache, search services |
| `docker` | TCP + UDP | 2375-2376, 3000, 5000, 5432, 6379, 8000, 8080, 8443, 27017 | Docker daemon and common published ports |
| `backend` | TCP | 3000, 4000, 5000-5001, 8000, 8008, 8080-8081, 8088, 8443, 9000, 9090 | Backend API/worker ports |
| `frontend` | TCP | 3000-3001, 4200, 5173-5174, 5500, 8080-8081, 19006 | Frontend dev/bundler/preview ports |

### Commands

```powershell
portscope profile list
portscope profile show databases
portscope profile databases
portscope --config config\profiles.example.toml profile list
portscope --config config\profiles.example.toml profile api
portscope profile development --detailed
portscope profile development --protocol udp
```

- `profile list`: lists built-in and user profiles with source, protocol, merged ports, and description.
- `profile show NAME`: definition, merged ranges, port count.
- `profile NAME`: scans occupied ports, then shows only entries whose local port is in the profile's port set and match its protocol; optional `detailed` preference comes from the profile and can be forced with `--detailed`; `--protocol` overrides the profile protocol; all global flags apply.

### Configuration File

- Default location: `%APPDATA%\PortScope\config.toml` (for example `C:\Users\<you>\AppData\Roaming\PortScope\config.toml`).
- Explicit file: `portscope --config PATH ...`.
- Missing default config is fine: built-in profiles work. A missing file explicitly passed with `--config` is an error.
- PortScope only reads this file. It never creates or overwrites user configuration.
- Unknown/malformed fields, invalid port numbers (0 or >65535), reversed ranges (`9000-8000`), invalid protocol values, or invalid profile names are reported with clear errors including file path and profile context.
- A user profile with the same name as a built-in overrides that built-in definition **in memory** for that invocation.
- If the file cannot be read or parsed, the command exits with an error instead of silently ignoring a broken config.

Example (`config/profiles.example.toml` in this package):

```toml
# Copy to %APPDATA%\PortScope\config.toml, or pass with --config
[profiles.development]
description = "Local web, API, and bundler ports (customized example)"
ports = [3000, 3001, "4200-4201", 5173, "8000-8081", 8443]
protocol = "tcp"
detailed = true

[profiles.api]
description = "API stack with local PostgreSQL and Redis"
ports = ["9000-9010", 5432, 6379]
protocol = "tcp"
detailed = false

[profiles.local-udp]
description = "Local UDP discovery and media ports"
ports = [53, "5353-5355", 1900]
protocol = "udp"
detailed = true
```

Profile fields: `description` (string), `ports` (integers and/or `"START-END"` strings), `protocol` (`"tcp"`, `"udp"`, `"both"`, optional, default both), `detailed` (boolean, optional, default false). Profile names allow letters, digits, `.`, `_`, `-`.

---

## Snapshots and Diff

### Snapshots

```powershell
portscope snapshot save baseline
portscope snapshot save after-upgrade --docker
portscope snapshot save before --output .\backups\before.json
portscope snapshot list
portscope snapshot show baseline
portscope snapshot show baseline --json
portscope --snapshot-dir .\examples\snapshots snapshot list
```

- Default directory: `%LOCALAPPDATA%\PortScope\snapshots\` (for example `C:\Users\<you>\AppData\Local\PortScope\snapshots\`). Override with `--snapshot-dir DIR` or `--output PATH` (`.json` file path or existing directory).
- Snapshot captures: UTC timestamp, hostname, OS, filter context (snapshot scope, both protocols, detailed, all_states=false), occupied ports (protocol/address/state/PID/process/interface), Docker status/context/warning/enrichment flags/containers/mappings, Windows excluded ranges, excluded query errors, and network interfaces. It reuses the same canonical JSON model as exports (`schema_version: "1.0"`, `document_type: "snapshot"`).
- Names: 1-64 characters, ASCII letters/digits/`.`/`_`/`-`, must begin with a letter or digit; Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`) are rejected.
- **Never overwrites silently**: snapshot files are created with exclusive create-new semantics. Saving an existing name fails with a clear error and leaves the original untouched.
- Duplicate/corrupt/missing handling: `snapshot list` scans `.json` files, shows valid snapshots as `OK`, and lists other files (for example a manually copied diff or export JSON) as `INVALID` with the parse/schema error instead of failing the whole listing. `snapshot show` reports missing names and invalid files clearly.

### Diff

```powershell
portscope diff before after
portscope diff before after --json
portscope --snapshot-dir .\examples\snapshots diff snapshot-before snapshot-after
portscope diff .\examples\snapshots\snapshot-before.json .\examples\snapshots\snapshot-after.json --json
```

- References: a bare snapshot name resolves in the snapshot directory (`NAME.json`); a path containing `/` or `\`, ending in `.json`, or absolute is loaded as a file path.
- Endpoint identity is `(protocol, address_family, local_address, local_port)` — **never PID**. Duplicate entries for the same identity are grouped so extra sockets/processes do not create false add/remove events.
- Reported changes:
  - `newly_occupied` and `released` endpoints.
  - `changed` endpoints with per-attribute before/after values: `process`, `state`, `source`, `interface`, `container_association`, `docker_mapping_added`, `docker_mapping_removed`, `docker_metadata`.
  - `excluded_ranges_added` and `excluded_ranges_removed` comparing family/protocol/start/end/administered.
- Compatibility warnings: hostname mismatch, snapshot scope mismatch, protocol filter mismatch, `all_states` mismatch, `requested_range` mismatch, inconsistent Docker running status or contexts, and excluded-range query errors. Diffs remain usable and list warnings; `compatible` in JSON is `false` when any warning exists.
- Terminal output prints sections `DIFF: BEFORE -> AFTER`, compatibility, `NEWLY OCCUPIED`, `RELEASED`, `CHANGED` (incl. process ownership and Docker metadata/association changes), excluded range changes, and summary. `--json` prints only the structured diff document to stdout.

### Included Examples

- `examples/snapshots/snapshot-before.json` — synthetic snapshot `before-demo` at `2026-12-16T09:00:00Z`
- `examples/snapshots/snapshot-after.json` — synthetic snapshot `after-demo` at `2026-12-16T09:05:00Z`
- `examples/diff-before-after.json` — generated by `diff` from the two snapshots: 1 newly occupied, 1 released, 1 changed, 1 excluded range added, 1 removed, 0 warnings
- `examples/export-detailed.json` — representative complete detailed TCP export document

These examples use synthetic data (host `DEV-WORKSTATION`, example addresses/processes) and are for documentation/validation. Run:

```powershell
portscope --snapshot-dir examples\snapshots snapshot list
portscope --snapshot-dir examples\snapshots diff snapshot-before snapshot-after
```

---

## JSON Export and Schema

```powershell
portscope export --format json --detail detailed --output ports.json
portscope export --format json --detail minimal --output ports.json
portscope export --format json --scope free --protocol tcp --range 1024-2000 --output free.json
portscope export --format json --detail detailed --docker --output ports.json
```

- `--format json` writes a single valid UTF-8 JSON document, pretty-printed with a trailing newline. It contains no ANSI sequences, banners, warnings, or status messages; warnings go to stderr.
- `--format csv|txt|md` remain available and retain their v1.0 layouts. JSONL is not implemented in 1.1.0 (deferred).
- `--detail detailed` implies `--all-states` for occupied scope; `--all-states` is rejected for free scope.
- `--docker` explicitly requests Docker inspection; it conflicts with `--no-docker` (error if both are given). Docker is enabled by default for exports unless `--no-docker` is set.
- The same canonical document model (`schema_version: "1.0"`) is shared by JSON export and snapshots; diff JSON uses a separate document shape with `document_type: "diff"`.

### Top-Level Document (`document_type: "export" | "snapshot"`)

| Field | Type | Notes |
|---|---|---|
| `schema_version` | string | `"1.0"` |
| `document_type` | string | `"export"` or `"snapshot"` |
| `generated_at` | string | UTC RFC 3339 timestamp ending in `Z` |
| `snapshot_name` | string \| null | Set for snapshots, `null` for exports |
| `system` | object | `{ "hostname": string, "operating_system": string }` |
| `filters` | object | `scope` (`occupied`/`free`/`snapshot`), `protocol` (`tcp`/`udp`/`both`), `detail` (`minimal`/`detailed`), `all_states` bool, `requested_range` (`null` or `{ "start": int, "end": int }`) |
| `docker` | object | See Docker document below |
| `ports` | array | Port entries, see below |
| `free_ranges` | array | `{ "protocol", "start", "end", "port_count", "status": "not_currently_bound" }` |
| `excluded_port_ranges` | array | `{ "address_family": "ipv4"\|"ipv6", "protocol": "tcp"\|"udp", "start": int, "end": int, "port_count": int, "administered": bool }` |
| `excluded_query_errors` | array | `{ "address_family", "protocol", "message" }` |
| `network_interfaces` | array | `{ "name", "alias", "index", "status", "is_up", "ipv4_addresses": [string], "ipv6_addresses": [string] }` |

All protocol values are lowercase (`tcp`/`udp`); address families are lowercase (`ipv4`/`ipv6`); TCP states are uppercase (`LISTENING`, `BOUND`, `PUBLISHED`, etc.); source is `windows` or `docker`. Optional values are explicit `null`, never omitted.

#### Docker Document

`{ "status": "running"|"unavailable"|"disabled", "context": string|null, "warning": string|null, "metadata_enriched": bool, "inspect_succeeded": bool, "containers": Container[], "mappings": Mapping[] }`

`Container`:
`id`, `name`, `image`, `status` (nullable), `compose_project` (nullable), `compose_service` (nullable), `compose_working_dir` (nullable), `networks`: `[{ "network": string, "ip_address": string|null }]`.

`Mapping`:
`context` (nullable), `container_name`, `container_id`, `image`, `container_status` (nullable), `container_ip` (nullable), `compose_project` (nullable), `compose_service` (nullable), `compose_working_dir` (nullable), `host_ip`, `host_port` (int), `container_port` (int), `protocol`.

#### Port Entry (`ports[]`)

| Field | Type | Notes |
|---|---|---|
| `protocol` | string | `tcp` or `udp` |
| `address_family` | string | `ipv4` or `ipv6` |
| `local_address` | string | Local IP text |
| `local_scope_id` | int | IPv6 scope ID, `0` when none |
| `local_port` | int | 1-65535 |
| `remote_address` | string \| null | Present for connected entries in detailed/all-states views |
| `remote_port` | int \| null | |
| `remote_scope_id` | int | `0` when none |
| `state` | string | e.g. `LISTENING`, `BOUND`, `PUBLISHED` |
| `source` | string | `windows` or `docker` |
| `interface_scope` | string | `wildcard`, `interface`, `loopback`, or `unknown` |
| `interface` | string \| null | Friendly adapter name; `null` for wildcard or unknown |
| `process` | object \| null | `{ "pid": int, "name": string\|null, "executable_path": string\|null }`, or `null` for Docker-only entries |
| `docker_mappings` | array | Zero or more Docker mapping objects identical to `docker.mappings[]` entries |

### Representative JSON Export Sample

Complete valid sample with one port, Docker correlation, one excluded range, and one interface (the full multi-port example is in `examples/export-detailed.json`):

```json
{
  "schema_version": "1.0",
  "document_type": "export",
  "generated_at": "2026-12-16T09:10:00Z",
  "snapshot_name": null,
  "system": {
    "hostname": "DEV-WORKSTATION",
    "operating_system": "Windows 11 Pro 25H2 (example)"
  },
  "filters": {
    "scope": "occupied",
    "protocol": "tcp",
    "detail": "detailed",
    "all_states": true,
    "requested_range": null
  },
  "docker": {
    "status": "running",
    "context": "desktop-linux",
    "warning": null,
    "metadata_enriched": true,
    "inspect_succeeded": true,
    "containers": [
      {
        "id": "1f2e3d4c5b6a798817263544536271809f8e7d6c5b4a39281726354453627180",
        "name": "shop-web",
        "image": "nginx:1.27-alpine",
        "status": "Up 12 minutes",
        "compose_project": "shop",
        "compose_service": "frontend",
        "compose_working_dir": "/srv/shop",
        "networks": [
          {
            "network": "shop_default",
            "ip_address": "172.18.0.4"
          }
        ]
      }
    ],
    "mappings": [
      {
        "context": "desktop-linux",
        "container_name": "shop-web",
        "container_id": "1f2e3d4c5b6a798817263544536271809f8e7d6c5b4a39281726354453627180",
        "image": "nginx:1.27-alpine",
        "container_status": "Up 12 minutes",
        "container_ip": "172.18.0.4",
        "compose_project": "shop",
        "compose_service": "frontend",
        "compose_working_dir": "/srv/shop",
        "host_ip": "0.0.0.0",
        "host_port": 8080,
        "container_port": 80,
        "protocol": "tcp"
      }
    ]
  },
  "ports": [
    {
      "protocol": "tcp",
      "address_family": "ipv4",
      "local_address": "0.0.0.0",
      "local_scope_id": 0,
      "local_port": 8080,
      "remote_address": null,
      "remote_port": null,
      "remote_scope_id": 0,
      "state": "LISTENING",
      "source": "windows",
      "interface_scope": "wildcard",
      "interface": null,
      "process": {
        "pid": 5200,
        "name": "python.exe",
        "executable_path": "C:\\srv\\shop\\web\\python.exe"
      },
      "docker_mappings": [
        {
          "context": "desktop-linux",
          "container_name": "shop-web",
          "container_id": "1f2e3d4c5b6a798817263544536271809f8e7d6c5b4a39281726354453627180",
          "image": "nginx:1.27-alpine",
          "container_status": "Up 12 minutes",
          "container_ip": "172.18.0.4",
          "compose_project": "shop",
          "compose_service": "frontend",
          "compose_working_dir": "/srv/shop",
          "host_ip": "0.0.0.0",
          "host_port": 8080,
          "container_port": 80,
          "protocol": "tcp"
        }
      ]
    }
  ],
  "free_ranges": [],
  "excluded_port_ranges": [
    {
      "address_family": "ipv4",
      "protocol": "tcp",
      "start": 50000,
      "end": 50059,
      "port_count": 60,
      "administered": true
    }
  ],
  "excluded_query_errors": [],
  "network_interfaces": [
    {
      "name": "Ethernet",
      "alias": "Intel(R) Ethernet Connection (example)",
      "index": 12,
      "status": "up",
      "is_up": true,
      "ipv4_addresses": [
        "192.168.1.20"
      ],
      "ipv6_addresses": [
        "fe80::1"
      ]
    }
  ]
}
```

### Diff JSON (`document_type: "diff"`)

Top-level fields:

- `schema_version`: `"1.0"`, `document_type`: `"diff"`
- `before`, `after`: `{ snapshot_name, generated_at, hostname, operating_system, scope, protocol, detail, all_states, requested_range, docker_status, docker_context }`
- `compatible`: boolean, `warnings`: string[]
- `newly_occupied`, `released`: arrays of endpoint records `{ protocol, address_family, local_address, local_port, states: [string], sources: [string], processes: [{pid, name, executable_path}], docker_mappings: [Mapping] }`
- `changed`: array of `{ endpoint: { protocol, address_family, local_address, local_port }, changes: [{ attribute, before, after }] }`
- `excluded_ranges_added`, `excluded_ranges_removed`: arrays of excluded-range objects
- `summary`: `{ newly_occupied, released, changed, excluded_added, excluded_removed, warnings }` (integer counts)

See `examples/diff-before-after.json` for a complete generated diff.

---

## Permissions, Reliability, and Performance

### Permissions

- Port table reads (`GetExtendedTcpTable`/`GetExtendedUdpTable`), `GetAdaptersAddresses`, `netsh ... show excludedportrange`, and snapshot/config file I/O work without elevation.
- Process names/paths use Toolhelp snapshots and process queries; some system/protected processes may not expose an executable path (shown as unavailable/`null`, not guessed).
- `check` bind probes may be affected by Windows access controls. A `WSAEACCES` probe denial is reported as an OS restriction, and existing socket conflicts are still detected without elevation. Elevated terminals can give more conclusive probes, but PortScope makes no absolute bindability guarantee either way.
- PortScope never changes socket state, firewall rules, exclusions, or system configuration, and requires no special privileges for read-only commands.

### Point-in-Time Semantics

- Every output describes state at capture time. `BINDABLE_AT_CHECK_TIME` and `free` ranges are not reservations, and another process can bind immediately after probes or scans finish.
- Probe sockets are closed immediately and never left open.
- Excluded ranges are OS facts, not a guarantee that every socket configuration cannot bind (observed live on Windows 11: port 50000 inside an administered excluded range still passed a bind probe).

### Performance

Measured on the validation machine (Windows 11 Pro 25H2, release build, PowerShell `Stopwatch`, 3 runs each):

| Operation | Measured |
|---|---|
| `occupied --protocol tcp --no-docker` | ~33-50 ms |
| `search postgres` | ~33-40 ms |
| `free --range 1024-65535 --protocol tcp` | ~32-37 ms |
| `interfaces` | ~20 ms |
| `reserved --protocol tcp` | ~162-189 ms (external `netsh` queries) |
| `check 65010 --protocol tcp --address 127.0.0.1 --no-docker` | ~189 ms incl. `netsh`, scan, probe |
| `watch --interval 0.1 --protocol tcp --no-docker --iterations 2` | ~150 ms total |

Design choices that keep overhead low:

- No Docker CLI calls unless Docker data is requested; `--no-docker` skips Docker completely.
- Docker inspection uses one `ps` call plus batched `inspect` chunks (40 IDs per command, one timeout each) rather than per-container calls.
- Watch scans sockets in-process each tick and refreshes Docker only every `--docker-interval`, reusing cached metadata in between.
- Config file is loaded once per invocation.
- Release profile uses thin LTO, single codegen unit, and symbol stripping; binary is approximately 2.8 MB.

---

## Project Structure

```text
portscope/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── CHANGELOG.md
├── .gitignore
├── config/
│   └── profiles.example.toml
├── examples/
│   ├── diff-before-after.json
│   ├── export-detailed.json
│   └── snapshots/
│       ├── snapshot-before.json
│       └── snapshot-after.json
├── scripts/
│   ├── build.ps1
│   └── install.ps1
├── src/
│   ├── main.rs          CLI dispatch and command orchestration
│   ├── lib.rs           module declarations and public crate surface
│   ├── cli.rs           clap argument definitions
│   ├── error.rs         structured error types
│   ├── model.rs         core endpoint/process/interface model
│   ├── scanner.rs       GetExtendedTcpTable/GetExtendedUdpTable socket table reads
│   ├── process.rs       Toolhelp process name and executable path lookup
│   ├── system.rs        hostname and OS version summaries
│   ├── interfaces.rs    GetAdaptersAddresses wrapper and address matching
│   ├── reserved.rs      excluded-port-range queries and parsing
│   ├── check.rs         diagnostic classification, Winsock bind probe, alternatives
│   ├── docker.rs        Docker CLI queries, batching, mapping correlation
│   ├── watch.rs         polling loop, event classification, Docker cache, Ctrl+C handler
│   ├── filter.rs        occupied filters and search haystack
│   ├── profiles.rs      built-ins and TOML profile config
│   ├── schema.rs        canonical versioned JSON model and validation
│   ├── snapshot.rs      snapshot names, storage, list/show
│   ├── diff.rs          endpoint identity, semantic diff, warnings
│   ├── export.rs        TXT/MD/CSV/JSON report generation
│   └── output.rs        terminal rendering for all commands
├── tests/
│   └── cli.rs           end-to-end CLI integration tests
└── target/
    └── release/
        └── portscope.exe
```

Architecture notes:

- Platform-specific Win32 unsafe code is isolated in `scanner.rs`, `process.rs`, `system.rs`, `interfaces.rs`, the Winsock bind probe in `check.rs`, and the console Ctrl+C handler in `watch.rs`; every unsafe block has a documented safety requirement/justification comment.
- Commands share one scan/build pipeline and one canonical JSON model (`schema.rs`), preventing drift between exports, snapshots, and diffs.
- Errors use structured error types/messages; no panics are used for user-facing failures.
- Dependencies: `chrono` (UTC timestamps), `clap` (derive CLI), `csv`, `serde`/`serde_json`, `toml`, and `windows-sys` (Win32 bindings on Windows only). No async runtime or heavy frameworks.

---

## Testing and Validation

### Automated Suite

Validated on Windows 11 Pro 25H2 with Rust/Cargo 1.99.1 (`x86_64-pc-windows-msvc`):

```powershell
cargo fmt --all -- --check                                        # passed
cargo clippy --all-targets --all-features -- -D warnings          # passed, no warnings
cargo test                                                        # 153 passed: 128 unit + 25 CLI integration
cargo build --release                                             # passed
```

Coverage highlights:

- **Unit tests (128)**: diagnostic classification (existing conflict precedence, `WSAEADDRINUSE`, `WSAEACCES` with/without excluded range, `WSAEADDRNOTAVAIL`, unsupported errors, unavailable/unknown paths), address/protocol conflict semantics including IPv4/IPv6 wildcards and cross-family notes, excluded-range row parsing and dynamic-range separation, Docker JSON parsing/batched inspect template parsing/Compose label decoding/correlation and failure paths, interface/address matching and `interface_scope`, search and filter behavior, profile parsing/validation/built-ins/overrides, snapshot serialization/name validation/duplicate refusal/corrupt handling, endpoint identity and diff grouping/attribute changes/warnings, canonical JSON validity, and mocked watch change classification.
- **Integration tests (25)**: spawn the real binary for TCP/UDP inspection and `check` diagnostics, process ID presence without hardcoded PIDs, Docker failure/unavailable graceful behavior, snapshot create/load/list/compare lifecycle, TXT/MD/CSV/JSON exports, filters/search/profiles, and watch startup/shutdown using `--iterations`. Dynamic ports are used instead of hardcoded PIDs/containers/ports.

### Manual/Live Validation Performed

- Windows 11 real socket inspection, `check` on occupied and bindable ports, `reserved` (live excluded ranges), `interfaces` (real adapters), and `docker` against a running Docker daemon with real containers/Compose metadata. The global Docker context (`kiri`) was confirmed unchanged after all tests.
- PowerShell redirection test: `occupied` stdout redirected with `--no-color` produced 0 ANSI escape bytes and exit 0; a failing Docker lookup still exited 0 with the warning on stderr and normal output on stdout (PowerShell 5.1 `$ErrorActionPreference = "Stop"` nuance described in Troubleshooting).
- Usage errors returned exit code 2 with stdout empty and the error on stderr.
- Example validation: `--snapshot-dir examples/snapshots snapshot list` reports 2 valid snapshots, 0 invalid; `diff` generated `examples/diff-before-after.json`; `--config config/profiles.example.toml profile list/show/api` validated; `examples/export-detailed.json` validated against the snapshot schema via a temporary snapshot and removed.

### Not Verified / Environment Limits

- Interactive Ctrl+C delivery through a real console keypress was not exercised in automated tests; shutdown logic is covered by unit/integration tests using `--iterations` and the handler code compiles under the Windows target. Manual Ctrl+C in a real console should be considered a manual check.
- Docker behavior was validated only against Docker Desktop Linux containers on the local Windows host. Remote Docker contexts, Podman, Windows containers, and daemon permission edge cases are handled as graceful unavailable/partial states but were not individually validated.
- Windows on ARM, older Windows versions (before Windows 10), and non-English Windows display languages were not tested (excluded-range parsing intentionally relies on numeric rows rather than localized headings).
- Elevated vs non-elevated differences across all processes/protected services were not exhaustively enumerated; unreadable paths are represented as unavailable.
- No long-running soak test of `watch` (hours/days) was performed; real watch was validated for startup, cycles, and Docker cadence on the live system.

---

## Troubleshooting

| Symptom | Explanation / Action |
|---|---|
| PowerShell throws a `NativeCommandError` mentioning a Docker warning when `$ErrorActionPreference = "Stop"` is set | The warning is written to stderr while exit code is `0` and results are on stdout. PowerShell 5.1 converts native stderr into a terminating error under that preference. Use `--no-docker`, fix Docker, or run with default `$ErrorActionPreference = "Continue"`. |
| Docker shows `Unavailable` | Docker CLI not found (PATH or `%ProgramFiles%\Docker\Docker\resources\bin\docker.exe`), daemon not running, or a slow/invalid context. Normal port inspection still works. Use `--context NAME` or `--no-docker`. `docker` output distinguishes unavailable metadata from known-absent fields. |
| Docker context concerns | PortScope never changes the global context. Pass `--context NAME` for one invocation only; it is forwarded as `--context NAME` to individual Docker CLI calls. |
| `check` says `BIND_FAILED` with `WSAEACCES` | The bind probe was denied, but no covering excluded range or existing socket conflict was proven. This is an OS/policy restriction, not a proven occupied port. Try an elevated terminal or another address/port. |
| A port inside a reported excluded range probes as bindable | Observed on real Windows 11 for port 50000. Excluded ranges are reported as facts and are not absolute across all socket configurations; trust the probe result and its point-in-time caveat. |
| `reserved` shows query errors | An individual `netsh` query failed or timed out (4s). Other family/protocol results are still shown; JSON records each error in `excluded_query_errors`. Run `netsh interface ipv4 show excludedportrange protocol=tcp` manually to diagnose. |
| `snapshot list` shows `INVALID` files | `snapshot list` scans all `.json` files in its directory. A copied diff/export or corrupt file is reported as `INVALID` with its error; valid snapshots are unaffected. Keep unrelated JSON files outside the snapshot directory. |
| `snapshot save` fails with "already exists" | Snapshots are never overwritten silently. Choose a new name, pass `--output` with a new file, or manage the old file yourself. |
| `--config PATH` fails to load | The file path is missing, unreadable, malformed TOML, or has invalid fields/ports/profile names. The error includes the path and reason. The default config is optional, but an explicitly passed missing file is an error. |
| `profile NAME` shows fewer ports than expected | Profiles select occupied ports in the profile port set matching its protocol (default both unless specified in the profile or `--protocol`). No port is reserved or synthesized if nothing is listening. |
| `free` shows a port that cannot be bound by another program | `free` is a point-in-time check of currently bound sockets, not a bind probe or reservation. Use `check PORT` for diagnostics. |
| Watch prints status messages when redirected | Events go to stdout; headers, baseline, Docker cache notices, and shutdown go to stderr. Redirect streams separately in PowerShell if needed. |
| Localized/non-English Windows | IP table reads and interface enumeration use Windows APIs; excluded-range parsing matches numeric rows, not localized headings. Output itself is English only. |

---

## Backward Compatibility

All v1.0 commands and flags continue to work: `overview` behavior on no subcommand, `occupied`, `free`, `inspect`, `export` with TXT/Markdown/CSV and minimal/detailed levels, `--no-color`, `--no-docker`, and window/range checks. Existing exports keep their layouts.

There are no intentional breaking changes in 1.1.0. Additive changes include the JSON export format, profile config parsing (only read when present), snapshot/diff documents with `schema_version: "1.0"`, new commands and filters, and slightly improved Docker context wording in terminal output. See `CHANGELOG.md` for the complete list.
