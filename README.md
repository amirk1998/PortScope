# Portscope 1.0.0

Portscope is a lightweight command-line port inspector for Windows 11 x64. It lists occupied TCP and UDP ports, identifies the owning process, finds port ranges that are not currently bound, and correlates Docker-published host ports with the running containers behind them.

It reads the live Windows socket tables through the IpHelper API (`GetExtendedTcpTable` and `GetExtendedUdpTable`) instead of parsing localized `netstat` output. Docker is optional: if the Docker CLI or daemon is unavailable, Portscope prints a short warning to stderr and continues with Windows socket inspection only.

## Highlights

- Occupied ports: TCP listeners and bound UDP sockets by default, IPv4 and IPv6, local IP and port, TCP state, PID, process name, and executable path when accessible.
- Detailed view: every TCP state (including established, time-wait, and other transient states) with remote endpoints.
- Free ports: fast range calculation over a requested range with compact consecutive ranges, available for TCP, UDP, or both.
- Docker awareness: detects containers published by the active Docker context (or a context selected with `--context`), tags them with `[DOCKER]`, shows container name, ID, image, host and container ports, protocol, and context, and keeps multiple containers or mappings sharing one host port.
- Docker fallback entries: host ports published by Docker but not visible in the Windows socket table (common with WSL2-backed contexts) are still listed as `PUBLISHED` entries with source `docker`, and are treated as occupied by the free-port finder.
- Inspection: `portscope inspect <PORT>` shows every known endpoint and Docker mapping for one port.
- Exports: TXT, Markdown, and CSV at `minimal` and `detailed` levels, with UTF-8 output, stable columns, no decorative terminal formatting, and predictable filenames.
- Terminal-safe: aligned plain-text tables, optional ANSI color only when the terminal supports it, and no ANSI escapes when output is redirected or piped.
- Small dependency set and no background process: one short-lived Docker CLI invocation at most, with timeouts.

## Requirements

- Windows 10 or Windows 11 x64. The primary target and validation platform is Windows 11 x64.
- No runtime is required for the prebuilt `portscope.exe`.
- Building from source requires:
  - Stable Rust 1.85 or newer (`rustup`, `cargo`, `rustc`) using the `x86_64-pc-windows-msvc` toolchain.
  - Visual Studio Build Tools with the "Desktop development with C++" workload (linker and Windows SDK).
- Optional Docker support requires `docker.exe` on `PATH` or in the default Docker Desktop location `%ProgramFiles%\Docker\Docker\resources\bin\docker.exe`. The Docker daemon does not need to be running for the rest of Portscope to work.

## Project Layout

```text
portscope/
  Cargo.toml
  Cargo.lock
  README.md
  .gitignore
  src/
    main.rs      CLI entry point, dispatch, export file handling
    lib.rs       Library module declarations
    cli.rs       Command-line arguments, validation, shared enums
    model.rs     Data model, port ranges, formatting helpers
    scanner.rs   Socket table collection, Docker correlation, free ranges
    docker.rs    Docker CLI discovery, execution, and port mapping parsing
    process.rs   PID to process name and executable path resolution
    system.rs    Hostname, Windows version, timestamps
    output.rs    Terminal rendering, color detection
    export.rs    TXT, Markdown, and CSV export rendering
    error.rs     Application error type
  tests/
    cli.rs       End-to-end CLI integration tests
  scripts/
    build.ps1    Format check, clippy, tests, release build
    install.ps1  Optional per-user install and PATH helper
```

## Build on Windows

From a PowerShell prompt in the `portscope` directory:

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release
```

The executable is written to `target\release\portscope.exe`.

Alternatively, run the build script, which performs the same checks and then prints the binary path and size:

```powershell
.\scripts\build.ps1
```

If PowerShell blocks local scripts because of the execution policy, run the script for this process only:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

If `cargo` is not recognized, install Rust from <https://rustup.rs/> and open a new terminal so that `%USERPROFILE%\.cargo\bin` is on `PATH`.

A prebuilt Windows x64 release binary is included in the release archive at `target\release\portscope.exe`.

## Run and Add to PATH

Run directly from the build output:

```powershell
.\target\release\portscope.exe
.\target\release\portscope.exe --help
```

### Convenience install (optional)

`scripts\install.ps1` copies the release binary to `%LOCALAPPDATA%\Programs\portscope\portscope.exe` and adds that directory to your user `PATH`. It does not require administrator rights.

```powershell
.\scripts\build.ps1
.\scripts\install.ps1
```

Open a new terminal afterwards and run:

```powershell
portscope --version
```

Useful options:

```powershell
.\scripts\install.ps1 -NoPathUpdate
.\scripts\install.ps1 -Destination "D:\Tools\portscope"
```

### Manual setup without the script

1. Create a folder such as `%LOCALAPPDATA%\Programs\portscope`.
2. Copy `target\release\portscope.exe` into it.
3. Add that folder to your user `PATH` (Settings > System > About > Advanced system settings > Environment Variables, or `[Environment]::SetEnvironmentVariable`).
4. Open a new terminal and run `portscope --help`.

A temporary alias for the current PowerShell session also works:

```powershell
Set-Alias portscope "$env:USERPROFILE\Documents\Tools\portscope.exe"
```

### Permissions

- Normal use does not require administrator rights. The socket tables used by Portscope are readable by standard users.
- The PID and process name for most sockets are available without elevation. The full executable path can be missing for protected or system processes, processes of another user, or processes that deny query access. Running an elevated terminal may resolve more paths, but it is not required.
- Docker detection only needs whatever permissions your user already has to run `docker ps` for the selected context.

### Uninstall

Delete `%LOCALAPPDATA%\Programs\portscope` (or your chosen destination) and remove that folder from your user `PATH` if you added it.

## Usage

Global options can appear before or after a subcommand:

```text
--no-color       Disable colored terminal output
--no-docker      Skip Docker integration entirely
--context NAME   Docker context to use instead of the active context
-h, --help       Show help
-V, --version    Show version
```

### Overview

```powershell
portscope
```

Shows host and system information, Docker status, a compact table of occupied ports (TCP listeners, bound UDP sockets, and Docker-published ports), and a summary that counts hidden transient TCP states. Established and other non-listening TCP states are excluded here; use `occupied --detailed` to see them.

### Occupied ports

```powershell
portscope occupied
portscope occupied --proto tcp
portscope occupied --proto udp
portscope occupied --proto both
portscope occupied --detailed
```

- Default protocol is `both`. `--proto` accepts `tcp`, `udp`, or `both` (alias `all`).
- Compact mode (`occupied` or `occupied --proto ...`) lists TCP listeners, bound UDP sockets, and Docker-published ports.
- `--detailed` includes every TCP state with remote endpoints and prints per-entry Docker mapping details and executable paths when available.

### Free ports

```powershell
portscope free
portscope free --range 3000-9000
portscope free --range 3000-9000 --proto both
portscope free --range 8080 --proto udp
```

- Default range is `1024-65535`; a single port such as `8080` is also accepted.
- Default protocol is `tcp`; use `--proto udp` or `--proto both` as needed.
- Consecutive available ports are compressed into ranges.
- "Free" means not currently bound or published in this snapshot. It is not a guarantee that the port can be bound: Windows excluded port ranges, permissions, and another process binding the port between the scan and use can still prevent binding.

To check Windows excluded port ranges yourself:

```powershell
netsh interface ipv4 show excludedportrange protocol=tcp
netsh interface ipv6 show excludedportrange protocol=tcp
```

### Inspect a port

```powershell
portscope inspect 5432
portscope inspect 5433 --proto tcp
portscope inspect 53 --proto udp
```

Lists every endpoint for the port (all protocols and states by default), including local and remote endpoints, address family, state, PID, process, executable path, source, and full Docker mapping details (container ID, image, host-to-container mapping, context). Sockets with the same port on the same address are not merged; each endpoint is shown individually.

### Export

```powershell
portscope export --format md --detail detailed --output ports.md
portscope export --scope free --range 3000-9000 --format csv --output free.csv
portscope export --scope occupied --format txt --detail minimal
portscope export --scope occupied --proto tcp --format csv --detail detailed --output tcp.csv
portscope export --scope free --format md --detail minimal --output .\reports\
```

Export options:

| Option | Values | Default | Notes |
| --- | --- | --- | --- |
| `-f, --format` | `txt`, `md` (alias `markdown`), `csv` | `md` | Output syntax |
| `-d, --detail` | `minimal`, `detailed` | `minimal` | Output level |
| `-o, --output` | path | current directory | File path or directory |
| `--scope` | `occupied`, `free` | `occupied` | What to export |
| `--proto` | `tcp`, `udp`, `both` | `both` for occupied, `tcp` for free | Protocol filter |
| `--range` | `START-END` or single port | `1024-65535` | Free scope only |
| `--all-states` | flag | off | Include every TCP state in minimal occupied exports; implied by `--detail detailed` |

#### Output path and default filenames

- If `--output` is omitted, the report is written to the current directory.
- If `--output` points to an existing directory, or ends with `\` or `/`, the report is written inside that directory using the default filename. Missing directories are created.
- Otherwise `--output` is used as the exact file path. Missing parent directories are created.
- Default filename: `portscope-<scope>-<detail>-<YYYYMMDD-HHMMSS>.<ext>`
  - Example: `portscope-free-minimal-20261216-133550.md`
- A confirmation line is printed to stdout with the format, byte count, and resolved path. Exported files never contain ANSI escapes.

#### Export formats

- All formats are UTF-8 without a byte-order mark and use `\n` line endings.
- CSV files start with a header row, use RFC 4180-style quoting only when required, and represent missing values as empty fields. There is no preamble or metadata line before the header.
- TXT and Markdown files represent missing values as `-`. Tabs, newlines, and repeated whitespace in captured text are collapsed to single spaces, and `|` is escaped as `\|` inside tables.
- Token conventions: protocols are lowercase (`tcp`, `udp`); families are `ipv4`/`ipv6`; Docker flags are `yes`/`no`; source is `windows`/`docker`; Docker status is `running`/`unavailable`/`disabled`; protocol filter is `tcp`/`udp`/`both`.

**Occupied minimal**

- TXT and Markdown: compact table with rows flattened one per Docker mapping:
  `PROTO | LOCAL ADDRESS | STATE | PID | PROCESS | DOCKER | CONTAINER | CONTAINER PORT | IMAGE`
- CSV header:
  `protocol,local_address,local_port,state,pid,process_name,docker,container_name,container_port,image`
- Docker-published entries include `docker=yes`, container name, container port, and image. A host port published to multiple containers produces one row per mapping.

**Occupied detailed**

- Markdown: metadata bullets followed by `## Occupied Entries` and a 16-column table:
  `Protocol | Family | Local address | Remote address | State | PID | Process | Executable path | Docker | Container | Container ID | Image | Host endpoint | Container port | Context | Source`
- TXT: metadata header followed by one numbered block per entry (`[1] TCP 0.0.0.0:5432`), key/value fields, and `Docker mapping:` blocks for each mapping.
- CSV header:
  `generated_at,hostname,operating_system,protocol,address_family,local_address,local_port,state,remote_address,remote_port,pid,process_name,executable_path,docker,docker_status,docker_context,container_name,container_id,image,container_port,source`

**Free minimal**

- TXT: `PROTO | RANGE | PORT COUNT` pipe table with a bindability note.
- Markdown: a section per protocol with `| Range | Start port | End port | Port count |`.
- CSV header:
  `protocol,range_start,range_end,port_count,status`
  where `status` is `not_currently_bound`.

**Free detailed**

- TXT: metadata header, then a section per protocol (`TCP - NOT CURRENTLY BOUND`, `UDP - NOT CURRENTLY BOUND`) with free port count, range count, and the compact ranges.
- Markdown: metadata bullets and per-protocol sections with range tables.
- CSV header:
  `generated_at,hostname,operating_system,docker_status,docker_context,scope,protocol_filter,requested_range,protocol,range_start,range_end,port_count,status,basis`

## How It Works

### Socket table collection

- TCP data comes from `GetExtendedTcpTable` with `TCP_TABLE_OWNER_PID_ALL`; UDP data comes from `GetExtendedUdpTable` with `UDP_TABLE_OWNER_PID`, for both IPv4 and IPv6.
- Buffers are sized dynamically and retried on `ERROR_INSUFFICIENT_BUFFER` up to four times; if the table size keeps changing, the scan reports an error instead of looping. Rows are bounds-checked before reading.
- IPv6 queries are optional: if Windows reports `ERROR_NOT_SUPPORTED`, IPv6 rows are skipped; other API errors are reported as errors.
- UDP rows are modeled as `BOUND`; TCP states map to labels such as `LISTENING`, `ESTABLISHED`, `TIME_WAIT`, and `CLOSE_WAIT`.
- Process metadata is resolved per unique PID with `QueryFullProcessImageNameW` using limited query rights. Process names fall back to a ToolHelp32 snapshot when the path cannot be opened. PID 4 is shown as `System` without a path. Sockets for processes that disappear between calls are still listed with available metadata.
- Rows with local port 0 are ignored.

### Docker integration

- Docker CLI lookup checks each `PATH` directory for `docker.exe`, then `%ProgramFiles%\Docker\Docker\resources\bin\docker.exe`.
- The active context is read with `docker context show` (2 second timeout). If `--context NAME` is supplied, it is used instead and `docker context show` is skipped.
- Running containers are queried with:
  `docker [--context NAME] ps --no-trunc --format {{json .}} --filter status=running` (4 second timeout).
- Each published mapping is parsed from Docker's `Ports` string, including IPv4 and IPv6 host addresses, IPv6 brackets and legacy `:::port` form, UDP, port ranges, and host ranges mapped to a single container port. Exposed-only ports (no `->`) and non-TCP/UDP protocols are ignored.
- Correlation requires the same protocol and matching host port:
  1. Exact host IP match to a Windows socket local IP.
  2. Docker wildcard IP (`0.0.0.0` or `::`) matching the socket's address family.
  3. Socket wildcard IP matching a specific Docker mapping IP in the same family.
  Only the best-ranked matching mappings are attached to a socket, so all containers sharing that host endpoint are preserved.
- Mappings with no matching Windows socket are grouped by `(protocol, host IP, host port)` and emitted as `PUBLISHED` entries with source `docker`, no PID/process/path, and attached Docker mappings. This is how ports published through a WSL2-backed context can still be seen.
- Docker failures (missing CLI, unavailable daemon, missing context, timeout, malformed output) never fail the scan. Portscope records an unavailable Docker snapshot, prints `portscope: warning: ...` to stderr, and continues. The exit code remains 0.
- Free-port checks treat every socket in the snapshot as occupied regardless of state, plus every Docker-published host port.

### Free range calculation

- Builds occupied port sets from the full snapshot (all TCP states, bound UDP sockets, and Docker-published ports), then scans the requested range once and merges consecutive available ports into compact ranges.
- No sockets are opened or bound during the check, so it is fast and does not disturb running applications.

### Color and output streams

- Color is enabled only when stdout is an interactive terminal, `--no-color` is not set, `NO_COLOR` is unset, `TERM` is not `dumb`, and Windows virtual terminal processing can be enabled.
- Piped or redirected stdout never contains ANSI escapes.
- Normal reports go to stdout. Docker warnings and fatal errors go to stderr.
- Exit codes: `0` on success (including when Docker is unavailable), `1` for runtime, scan, or export failures, and `2` for command-line usage errors from clap.

## Docker, WSL2, and Limitations

- **Single context per invocation.** Portscope queries the active Docker context or the single context passed with `--context`. Mappings from other contexts are not merged automatically. Run once per context if you use several contexts.
- **WSL2 and Docker Desktop backends.** With WSL2-backed contexts or certain Docker Desktop networking modes, published host ports may be served by a WSL or Docker proxy and may not appear in the Windows socket table. Portscope still lists those ports as `PUBLISHED` Docker-only entries and excludes them from free ranges. A Docker-only entry has no Windows PID/process/path because Windows has no matching socket row for it.
- **Host port visibility.** Only ports reported by `docker ps` for running containers are used. Stopped containers, exposed-only ports, internal container-to-container ports, host-networking containers, Docker Swarm services without published ports, Kubernetes, and non-Docker proxies are outside Version 1.0 scope.
- **Docker CLI parsing.** Docker's own formatting quirks determine what can be parsed. Malformed port segments are skipped, and a completely unparsable `docker ps` line makes the Docker snapshot unavailable with a warning.
- **"Free" is snapshot-based.** Portscope does not query Windows excluded port ranges, Hyper-V/WSL reservations, firewall rules, or permissions, and it cannot prevent another process from binding a port after the scan. Treat its output as "not currently bound or published in this snapshot".
- **Process details.** The executable path is optional. Protected processes, system-owned sockets, other users' processes, and processes exiting during the scan may show `-` or only a process name. PID 4 is shown as `System` without a path.
- **Elevation.** Running as administrator can improve executable-path coverage for some protected processes, but normal inspection works without elevation.
- **Windows only.** Socket scanning uses Windows IpHelper APIs. Non-Windows builds compile the library but return an explicit error for socket inspection.
- **Snapshot timing.** Socket tables and Docker data are sampled separately. Very short-lived sockets or containers starting/stopping during the scan can be missed or listed slightly out of sync. Such races never crash the tool.
- **Not implemented in Version 1.0 (deliberately deferred).**
  - Interactive TUI or continuous watch mode: a static, script-friendly CLI covers the core workflow with less complexity. Poll externally if needed.
  - Packet capture, bandwidth statistics, or per-connection throughput.
  - Remote host scanning over SSH or WinRM.
  - Automatic binding tests for free ports: binding every candidate would be slow, could collide with real services, and still would not be race-free.
  - Automatic Docker context enumeration/merging: each context is queried explicitly.
  - Service-name resolution, firewall-rule inspection, and saved configuration profiles.

## Testing

Portscope has 64 unit tests and 12 CLI integration tests. All tests run with:

```powershell
cargo test
```

Coverage includes:

- Port range parsing, validation, single ports, and bounds errors.
- TCP state mapping and endpoint formatting for IPv4 and IPv6.
- Free range compaction, empty/boundary ranges, exclusion of all TCP states and Docker-published ports.
- Docker `Ports` parsing: IPv4/IPv6, wildcards, UDP, ranges, single container port mapped from a host range, malformed and unpublished segments, JSON lines, missing names, error summarization, and CLI lookup precedence.
- Host-to-Docker correlation: exact match, wildcard matches per address family, exact-over-wildcard ranking, protocol/port separation, unmatched grouping into Docker-only entries, multiple mappings on one host port, and process metadata attachment.
- Terminal output: overview, compact and detailed occupied views, Docker-only notes, inspect output for present/absent/Docker-only ports, free view and disclaimer, and ANSI coloring only when enabled.
- Exports: TXT, Markdown, and CSV at minimal and detailed levels for occupied and free scopes, CSV parsing and quoting, default filename and output path rules, nested directory creation, UTF-8 preservation, and unavailable Docker metadata.
- Process lookup: Windows path basename extraction, current process resolution, special/unavailable PIDs, and missing Docker CLI lookup.
- Live Windows tests: reading real TCP/UDP socket tables without Docker, plus CLI integration tests that spawn the built binary for help, version, overview, occupied, free, inspect, Docker-unavailable fallback, validation errors, and real export files.

Note: live tests and CLI integration tests inspect the machine's current sockets and may query the local Docker context. They do not require Docker to be running.

## Troubleshooting

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| `portscope: warning: Docker ...` | Docker CLI missing, daemon stopped, or context unreachable | Start Docker or run `docker context ls`/`docker info`; use `--no-docker` to silence Docker checks; inspection still works. |
| Docker warning mentions a context you did not expect | Active Docker context differs | Pass `--context NAME` or switch with `docker context use NAME`. |
| Process or executable path is `-` | Process is protected, owned by another user, or exited | Process name may still appear from the ToolHelp snapshot; run elevated if you need more paths. |
| A reported free port cannot be bound | Windows excluded port range, permission, or race | Check `netsh interface ipv4 show excludedportrange protocol=tcp` and the IPv6 equivalent, then retry. |
| No color in a terminal | Output redirected, `NO_COLOR` set, `TERM=dumb`, or virtual terminal processing unavailable | Force color behavior with environment/terminal settings; `--no-color` is never required for piped output. |
| `portscope.ps1 cannot be loaded` | PowerShell execution policy | Run `powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1`. |
| `--output reports` creates a file named `reports` | Path did not exist and had no trailing separator | Create the directory first or use `--output .\reports\`. |
| `cargo` not found | Rust toolchain not on PATH | Reopen the terminal after installing Rust, or add `%USERPROFILE%\.cargo\bin` to PATH. |
