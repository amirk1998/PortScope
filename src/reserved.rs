use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::cli::ProtocolFilter;
use crate::model::{AddressFamily, ExcludedPortRange, ExcludedPorts, ExcludedQueryError, Protocol};

const NETSH_TIMEOUT: Duration = Duration::from_secs(4);
const CONSTANT_ADDRESS_FAMILIES: [AddressFamily; 2] = [AddressFamily::Ipv4, AddressFamily::Ipv6];
const ALL_PROTOCOLS: [Protocol; 2] = [Protocol::Tcp, Protocol::Udp];

/// Queries Windows excluded port ranges for IPv4 and IPv6, TCP and UDP.
///
/// Query failures are captured per family/protocol instead of aborting the
/// whole collection, so partial information remains usable.
pub fn collect_excluded_ports() -> ExcludedPorts {
    collect_excluded_ports_for(ProtocolFilter::Both)
}

pub fn collect_excluded_ports_for(filter: ProtocolFilter) -> ExcludedPorts {
    let mut ranges = Vec::new();
    let mut errors = Vec::new();
    for family in CONSTANT_ADDRESS_FAMILIES {
        for protocol in ALL_PROTOCOLS {
            if !filter.matches(protocol) {
                continue;
            }
            match query_excluded(family, protocol) {
                Ok(mut found) => ranges.append(&mut found),
                Err(message) => errors.push(ExcludedQueryError {
                    family,
                    protocol,
                    message,
                }),
            }
        }
    }
    ExcludedPorts { ranges, errors }
}

pub fn query_excluded(
    family: AddressFamily,
    protocol: Protocol,
) -> Result<Vec<ExcludedPortRange>, String> {
    let family_arg = match family {
        AddressFamily::Ipv4 => "ipv4",
        AddressFamily::Ipv6 => "ipv6",
    };
    let protocol_arg = format!("protocol={}", protocol.lower());
    let args: [&str; 5] = [
        "interface",
        family_arg,
        "show",
        "excludedportrange",
        protocol_arg.as_str(),
    ];
    let output = run_netsh(&args)?;
    parse_excluded_output(family, protocol, &output)
}

fn run_netsh(args: &[&str]) -> Result<String, String> {
    let mut child = Command::new("netsh")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("could not start netsh: {error}"))?;

    let (Some(stdout_pipe), Some(stderr_pipe)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("failed to capture netsh output pipes".to_string());
    };
    let stdout_thread = thread::spawn(move || read_all(stdout_pipe));
    let stderr_thread = thread::spawn(move || read_all(stderr_pipe));
    let started = Instant::now();

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() >= NETSH_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(format!(
                        "netsh timed out after {}s",
                        NETSH_TIMEOUT.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(format!("failed to wait for netsh: {error}"));
            }
        }
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout).into_owned();
    let stderr = String::from_utf8_lossy(&stderr).into_owned();
    if !status.success() {
        let detail = first_meaningful_line(&stderr)
            .or_else(|| first_meaningful_line(&stdout))
            .unwrap_or_else(|| format!("netsh exited with code {:?}", status.code()));
        return Err(detail);
    }
    Ok(stdout)
}

fn read_all(mut reader: impl Read) -> Vec<u8> {
    let mut buffer = Vec::new();
    let _ = reader.read_to_end(&mut buffer);
    buffer
}

fn first_meaningful_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Parses `netsh interface ipv4|ipv6 show excludedportrange protocol=tcp|udp`.
///
/// Only numeric rows are interpreted, so localized headings do not affect the
/// result. A trailing `*` marks an administered (statically reserved) range.
pub fn parse_excluded_output(
    family: AddressFamily,
    protocol: Protocol,
    output: &str,
) -> Result<Vec<ExcludedPortRange>, String> {
    let mut ranges = Vec::new();
    for (index, raw_line) in output.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let Ok(start_value) = tokens[0].parse::<u32>() else {
            continue; // Heading or separator line.
        };
        let Ok(end_value) = tokens[1].parse::<u32>() else {
            continue; // Unrelated text line that happens to start with a number.
        };
        if start_value == 0
            || end_value == 0
            || start_value > 65535
            || end_value > 65535
            || start_value > end_value
        {
            return Err(format!(
                "invalid excluded port range on line {}: '{}'",
                index + 1,
                line
            ));
        }
        let administered = tokens[2..].iter().any(|token| token.contains('*'));
        let range = ExcludedPortRange {
            family,
            protocol,
            start: start_value as u16,
            end: end_value as u16,
            administered,
        };
        if !ranges.contains(&range) {
            ranges.push(range);
        }
    }
    ranges.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| left.end.cmp(&right.end))
            .then_with(|| left.administered.cmp(&right.administered))
    });
    Ok(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_excluded_ranges_with_administered_marker() {
        let output = "\
Protocol tcp Port Exclusion Ranges

Start Port    End Port      Number of Ports
----------    --------      ---------------
      5985        5985                     1
     28385       28385                     1
     28390       28390                     1
     47001       47001                     1
     50000       50059                    60      *
";
        let ranges = parse_excluded_output(AddressFamily::Ipv4, Protocol::Tcp, output).unwrap();
        assert_eq!(ranges.len(), 5);
        assert_eq!(ranges[0].start, 5985);
        assert_eq!(ranges[0].end, 5985);
        assert!(!ranges[0].administered);
        assert_eq!(ranges[4].start, 50000);
        assert_eq!(ranges[4].end, 50059);
        assert!(ranges[4].administered);
        assert!(ranges[4].contains(50030));
        assert!(!ranges[4].contains(50060));
        assert_eq!(ranges[4].compact(), "50000-50059");
    }

    #[test]
    fn localized_headings_do_not_break_numeric_row_parsing() {
        let output = "\
Protokoll udp Portausschlussbereiche

Startport    Endport      Anzahl der Ports
---------    -------      ----------------
     50000       50059                    60   *
     60000       60000                     1
";
        let ranges = parse_excluded_output(AddressFamily::Ipv6, Protocol::Udp, output).unwrap();
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].protocol, Protocol::Udp);
        assert_eq!(ranges[0].family, AddressFamily::Ipv6);
        assert!(ranges[0].administered);
        assert!(!ranges[1].administered);
    }

    #[test]
    fn empty_output_yields_no_ranges() {
        let output = "\
Protocol tcp Port Exclusion Ranges

Start Port    End Port      Number of Ports
----------    --------      ---------------
";
        assert!(
            parse_excluded_output(AddressFamily::Ipv4, Protocol::Tcp, output)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rejects_malformed_numeric_rows() {
        let error = parse_excluded_output(
            AddressFamily::Ipv4,
            Protocol::Tcp,
            "     9000       3000        1\n",
        )
        .unwrap_err();
        assert!(error.contains("invalid excluded port range"));
        assert!(parse_excluded_output(AddressFamily::Ipv4, Protocol::Tcp, " 0 10 11\n").is_err());
    }

    #[test]
    fn excluded_ports_lookup_and_error_helpers_work() {
        let mut excluded = ExcludedPorts {
            ranges: vec![ExcludedPortRange {
                family: AddressFamily::Ipv4,
                protocol: Protocol::Tcp,
                start: 50000,
                end: 50059,
                administered: true,
            }],
            errors: vec![ExcludedQueryError {
                family: AddressFamily::Ipv6,
                protocol: Protocol::Udp,
                message: "netsh missing".to_string(),
            }],
        };
        assert!(
            excluded
                .find(AddressFamily::Ipv4, Protocol::Tcp, 50010)
                .is_some()
        );
        assert!(
            excluded
                .find(AddressFamily::Ipv6, Protocol::Tcp, 50010)
                .is_none()
        );
        assert!(
            excluded
                .find(AddressFamily::Ipv4, Protocol::Udp, 50010)
                .is_none()
        );
        assert_eq!(
            excluded.query_error(AddressFamily::Ipv6, Protocol::Udp),
            Some("netsh missing")
        );
        assert_eq!(
            excluded
                .ranges_for(AddressFamily::Ipv4, Protocol::Tcp)
                .len(),
            1
        );
        excluded.ranges.clear();
        assert!(
            excluded
                .ranges_for(AddressFamily::Ipv4, Protocol::Tcp)
                .is_empty()
        );
    }

    #[cfg(windows)]
    #[test]
    fn live_netsh_excluded_query_returns_parseable_results() {
        let ports = collect_excluded_ports_for(ProtocolFilter::Tcp);
        assert!(
            ports.errors.is_empty(),
            "unexpected netsh errors: {:?}",
            ports.errors
        );
        assert!(
            ports
                .ranges
                .iter()
                .any(|range| range.protocol == Protocol::Tcp)
        );
    }
}
