use std::env;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;

use portscope::check;
use portscope::cli::{
    Cli, Command, DetailLevel, ExportArgs, ExportScope, ProfileArgs, ProfileCommand,
    SnapshotCommand,
};
use portscope::diff;
use portscope::docker;
use portscope::error::AppError;
use portscope::export;
use portscope::filter::{self, EntryFilter};
use portscope::interfaces;
use portscope::model::ScanResult;
use portscope::output::{self, Style};
use portscope::profiles;
use portscope::reserved;
use portscope::scanner::{self, ScanOptions};
use portscope::schema;
use portscope::snapshot;
use portscope::watch::{self, WatchConfig};

fn main() {
    if let Err(error) = run() {
        eprintln!("portscope: error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), AppError> {
    let cli = Cli::parse();
    let style = Style::new(output::color_enabled(cli.no_color));
    let no_docker = cli.no_docker;
    let context = cli.context.clone();
    let config_path = cli.config.clone();
    let snapshot_dir = cli.snapshot_dir.clone();
    let scan_options = ScanOptions {
        use_docker: !no_docker,
        docker_context: context.clone(),
    };

    match cli.command {
        None => {
            let scan = scan_and_warn(&scan_options)?;
            print_stdout(&output::render_overview(&scan, style))
        }
        Some(Command::Occupied(args)) => {
            args.validate().map_err(AppError::message)?;
            let scan = scan_and_warn(&scan_options)?;
            let entry_filter = args.entry_filter();
            let base = scanner::filter_occupied(&scan, args.proto, args.detailed);
            let entries = entry_filter.apply_refs(&base, &scan.interfaces);
            let summary = entry_filter_summary(&entry_filter);
            print_stdout(&output::render_occupied_view(
                &scan,
                args.proto,
                args.detailed,
                &entries,
                summary.as_deref(),
                style,
            ))
        }
        Some(Command::Free(args)) => {
            let scan = scan_and_warn(&scan_options)?;
            let report = scanner::build_free_report(&scan, args.range, args.proto);
            print_stdout(&output::render_free(&scan, &report, style))
        }
        Some(Command::Check(args)) => {
            let scan = scan_and_warn(&scan_options)?;
            let excluded = reserved::collect_excluded_ports_for(args.protocol);
            let report =
                check::check_port(&scan, args.port, args.protocol, args.address, &excluded);
            print_stdout(&output::render_check(&report, &scan.interfaces, style))
        }
        Some(Command::Inspect(args)) => {
            let scan = scan_and_warn(&scan_options)?;
            print_stdout(&output::render_inspect(&scan, args.port, args.proto, style))
        }
        Some(Command::Reserved(args)) => {
            let excluded = reserved::collect_excluded_ports_for(args.protocol);
            print_stdout(&output::render_reserved(&excluded, args.protocol, style))
        }
        Some(Command::Interfaces(_)) => {
            let collected = interfaces::collect_interfaces()?;
            print_stdout(&output::render_interfaces(&collected, style))
        }
        Some(Command::Docker(_)) => {
            let collected = docker::collect_docker_snapshot(context.as_deref());
            if let Some(warning) = collected.warning.as_deref() {
                eprintln!("portscope: warning: {warning}");
            }
            print_stdout(&output::render_docker(&collected, style))
        }
        Some(Command::Watch(args)) => {
            args.validate().map_err(AppError::message)?;
            let config = WatchConfig {
                interval: Duration::from_secs_f64(args.interval),
                docker_interval: Duration::from_secs_f64(args.docker_interval),
                protocol: args.protocol,
                docker: args.docker,
                docker_context: context,
                iterations: args.iterations,
            };
            watch::run_watch(&config)
        }
        Some(Command::Search(args)) => {
            let scan = scan_and_warn(&scan_options)?;
            let entries = scanner::filter_occupied(&scan, args.proto, args.detailed);
            let matches = filter::search_entries_refs(&entries, &scan.interfaces, &args.query);
            print_stdout(&output::render_search(
                &args.query,
                args.proto,
                &matches,
                args.detailed,
                &scan,
                style,
            ))
        }
        Some(Command::Profile(args)) => {
            run_profile(&args, config_path.as_deref(), &scan_options, style)
        }
        Some(Command::Snapshot(args)) => match args.command {
            SnapshotCommand::List => {
                let dir = snapshot::resolve_snapshot_dir(snapshot_dir.as_deref())?;
                let snapshots = snapshot::list_snapshots(Some(&dir))?;
                print_stdout(&output::render_snapshot_list(&snapshots, &dir, style))
            }
            SnapshotCommand::Show(show) => {
                let path =
                    snapshot::resolve_snapshot_reference(&show.name, snapshot_dir.as_deref())?;
                let document = snapshot::load_snapshot(&path)?;
                if show.json {
                    let text = schema::to_json_pretty(&document)?;
                    print_stdout(&text)
                } else {
                    print_stdout(&output::render_snapshot_show(&document, Some(&path), style))
                }
            }
            SnapshotCommand::Save(save) => {
                snapshot::validate_snapshot_name(&save.name).map_err(AppError::message)?;
                let scan = scan_and_warn(&scan_options)?;
                let excluded = reserved::collect_excluded_ports();
                let document = schema::build_snapshot_document(&scan, &save.name, &excluded);
                let path = snapshot::save_snapshot(
                    &document,
                    &save.name,
                    save.output.as_deref(),
                    snapshot_dir.as_deref(),
                )?;
                println!(
                    "Saved snapshot '{}' ({} occupied endpoint(s), {} published Docker mapping(s), {} excluded range(s)) to {}",
                    save.name,
                    document.ports.len(),
                    document.docker.mappings.len(),
                    document.excluded_port_ranges.len(),
                    display_path(&path).display()
                );
                Ok(())
            }
        },
        Some(Command::Diff(args)) => {
            let before_path =
                snapshot::resolve_snapshot_reference(&args.before, snapshot_dir.as_deref())?;
            let after_path =
                snapshot::resolve_snapshot_reference(&args.after, snapshot_dir.as_deref())?;
            let before_document = snapshot::load_snapshot(&before_path)?;
            let after_document = snapshot::load_snapshot(&after_path)?;
            let result = diff::diff_documents(&before_document, &after_document);
            if args.json {
                let text = diff::diff_to_json(&result)?;
                print_stdout(&text)
            } else {
                print_stdout(&output::render_diff(&result, style))
            }
        }
        Some(Command::Export(args)) => {
            args.validate().map_err(AppError::message)?;
            if args.docker && no_docker {
                return Err(AppError::message(
                    "--docker conflicts with --no-docker; choose one Docker behavior",
                ));
            }
            let scan = scan_and_warn(&scan_options)?;
            run_export(&scan, &args)
        }
    }
}

fn scan_and_warn(options: &ScanOptions) -> Result<ScanResult, AppError> {
    let scan = scanner::scan(options)?;
    if let Some(warning) = scan.docker.warning.as_deref() {
        eprintln!("portscope: warning: {warning}");
    }
    Ok(scan)
}

fn run_profile(
    args: &ProfileArgs,
    config_path: Option<&std::path::Path>,
    scan_options: &ScanOptions,
    style: Style,
) -> Result<(), AppError> {
    let set = profiles::load_profiles(config_path)?;
    if let Some(command) = &args.command {
        return match command {
            ProfileCommand::List => print_stdout(&output::render_profile_list(&set, style)),
            ProfileCommand::Show { name } => {
                let profile = set
                    .get(name)
                    .ok_or_else(|| set.missing_profile_error(name))?;
                print_stdout(&output::render_profile_show(profile, &set, style))
            }
        };
    }
    let Some(name) = args.name.as_deref() else {
        return Err(AppError::message(
            "specify a profile name (for example 'portscope profile development') or use 'portscope profile list'",
        ));
    };
    let profile = set
        .get(name)
        .ok_or_else(|| set.missing_profile_error(name))?;
    let effective_protocol = args.proto.unwrap_or_else(|| profile.protocol_filter());
    let detailed = args.detailed || profile.is_detailed();
    let scan = scan_and_warn(scan_options)?;
    let base = scanner::filter_occupied(&scan, effective_protocol, detailed);
    let entries: Vec<_> = base
        .into_iter()
        .filter(|entry| profile.contains_port(entry.local_port))
        .collect();
    print_stdout(&output::render_profile_run(
        profile,
        &set,
        &scan,
        &entries,
        effective_protocol,
        detailed,
        style,
    ))
}

fn entry_filter_summary(filter: &EntryFilter) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(protocol) = filter.protocol {
        if protocol != portscope::cli::ProtocolFilter::Both {
            parts.push(format!(
                "protocol={}",
                protocol.label().to_ascii_lowercase()
            ));
        }
    }
    if let Some(port) = filter.port {
        parts.push(format!("port={port}"));
    }
    if let Some(range) = filter.port_range {
        parts.push(format!("port-range={}", range.compact()));
    }
    if let Some(address) = &filter.address {
        parts.push(format!("address={address}"));
    }
    if let Some(family) = filter.family {
        parts.push(format!("family={}", family.as_str().to_ascii_lowercase()));
    }
    if let Some(process) = &filter.process {
        parts.push(format!("process='{process}'"));
    }
    if let Some(pid) = filter.pid {
        parts.push(format!("pid={pid}"));
    }
    if filter.docker {
        parts.push("docker-only=true".to_string());
    }
    if let Some(container) = &filter.container {
        parts.push(format!("container='{container}'"));
    }
    if let Some(image) = &filter.image {
        parts.push(format!("image='{image}'"));
    }
    if let Some(project) = &filter.compose_project {
        parts.push(format!("compose-project='{project}'"));
    }
    if let Some(service) = &filter.compose_service {
        parts.push(format!("compose-service='{service}'"));
    }
    if let Some(interface) = &filter.interface {
        parts.push(format!("interface='{interface}'"));
    }
    if let Some(state) = &filter.state {
        parts.push(format!("state='{state}'"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn run_export(scan: &ScanResult, args: &ExportArgs) -> Result<(), AppError> {
    let proto = args.effective_proto();
    let content = match args.scope {
        ExportScope::Occupied => {
            let all_states = args.all_states || matches!(args.detail, DetailLevel::Detailed);
            export::render_occupied_export(scan, args.format, args.detail, proto, all_states)?
        }
        ExportScope::Free => {
            let report = scanner::build_free_report(scan, args.effective_range(), proto);
            export::render_free_export(scan, &report, args.format, args.detail, proto)?
        }
    };

    let default_name = export::default_filename(
        args.scope,
        args.detail,
        args.format,
        &scan.system.file_stamp,
    );
    let path = export::resolve_output_path(args.output.as_deref(), &default_name);
    export::write_export(&path, &content)?;

    let display_path = display_path(&path);
    println!(
        "Exported {} {} report ({}, {} bytes) to {}",
        args.scope.as_str(),
        args.detail.as_str(),
        args.format.label(),
        content.len(),
        display_path.display()
    );
    Ok(())
}

fn display_path(path: &PathBuf) -> PathBuf {
    if path.is_absolute() {
        return path.clone();
    }
    env::current_dir()
        .map(|directory| directory.join(path))
        .unwrap_or_else(|_| path.clone())
}

fn print_stdout(text: &str) -> Result<(), AppError> {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    match handle
        .write_all(text.as_bytes())
        .and_then(|()| handle.flush())
    {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(AppError::io("failed to write to stdout", error)),
    }
}
