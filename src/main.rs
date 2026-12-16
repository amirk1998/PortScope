use std::env;
use std::io::Write;
use std::path::PathBuf;

use clap::Parser;

use portscope::cli::{Cli, Command, DetailLevel, ExportArgs, ExportScope};
use portscope::error::AppError;
use portscope::export;
use portscope::model::ScanResult;
use portscope::output::{self, Style};
use portscope::scanner::{self, ScanOptions};

fn main() {
    if let Err(error) = run() {
        eprintln!("portscope: error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), AppError> {
    let cli = Cli::parse();

    if let Some(Command::Export(args)) = &cli.command {
        args.validate().map_err(AppError::message)?;
    }

    let options = ScanOptions {
        use_docker: !cli.no_docker,
        docker_context: cli.context.clone(),
    };
    let scan = scanner::scan(&options)?;

    if let Some(warning) = scan.docker.warning.as_deref() {
        eprintln!("portscope: warning: {warning}");
    }

    match cli.command {
        None => {
            let style = Style::new(output::color_enabled(cli.no_color));
            print_stdout(&output::render_overview(&scan, style))
        }
        Some(Command::Occupied(args)) => {
            let style = Style::new(output::color_enabled(cli.no_color));
            print_stdout(&output::render_occupied(
                &scan,
                args.proto,
                args.detailed,
                style,
            ))
        }
        Some(Command::Free(args)) => {
            let style = Style::new(output::color_enabled(cli.no_color));
            let report = scanner::build_free_report(&scan, args.range, args.proto);
            print_stdout(&output::render_free(&scan, &report, style))
        }
        Some(Command::Inspect(args)) => {
            let style = Style::new(output::color_enabled(cli.no_color));
            print_stdout(&output::render_inspect(&scan, args.port, args.proto, style))
        }
        Some(Command::Export(args)) => run_export(&scan, &args),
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
