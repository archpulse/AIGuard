// main.rs — CLI entry point for the AIGuard security scanner.
//
// Parses command-line arguments using clap, validates the target path,
// runs the scan via the library API, prints the report in the requested
// format, and exits with an appropriate code:
//   0 = no critical/high findings (pass)
//   1 = critical or high findings detected (fail)
//   2 = runtime error (bad path, invalid args)

use std::path::PathBuf;
use std::process;

use clap::Parser;

use aiguard::finding::Severity;
use aiguard::report::{self, OutputFormat};
use aiguard::ScanConfig;

/// AIGuard — AI-Generated Code Security Scanner
///
/// Scans source code for hardcoded secrets, injection vulnerabilities,
/// insecure dependencies, and dangerous configurations. Designed to catch
/// the security flaws that AI coding assistants routinely introduce.
#[derive(Parser)]
#[command(name = "aiguard")]
#[command(version = "0.1.0")]
#[command(about = "AI-generated code security scanner — catches what your copilot missed")]
#[command(long_about = "AIGuard scans source code for hardcoded secrets, injection \
    vulnerabilities, insecure dependencies, and dangerous configurations. \
    Designed to catch the security flaws that AI coding assistants routinely \
    introduce — the 45% of AI-generated code that ships with OWASP Top 10 \
    vulnerabilities.")]
struct Cli {
    /// File or directory to scan
    #[arg(value_name = "PATH")]
    path: PathBuf,

    /// Output format
    #[arg(short, long, default_value = "terminal", value_parser = parse_format)]
    format: OutputFormat,

    /// Minimum severity level to report
    #[arg(short = 's', long = "min-severity", default_value = "low", value_parser = parse_severity)]
    min_severity: Severity,

    /// Suppress banner and summary decorations (findings only)
    #[arg(short, long)]
    quiet: bool,
}

/// Parses the output format from a CLI string argument.
fn parse_format(s: &str) -> Result<OutputFormat, String> {
    match s.to_lowercase().as_str() {
        "terminal" | "term" | "t" => Ok(OutputFormat::Terminal),
        "json" | "j" => Ok(OutputFormat::Json),
        _ => Err(format!(
            "Invalid format '{}'. Valid options: terminal, json",
            s
        )),
    }
}

/// Parses the severity level from a CLI string argument.
fn parse_severity(s: &str) -> Result<Severity, String> {
    Severity::from_str_loose(s).ok_or_else(|| {
        format!(
            "Invalid severity '{}'. Valid options: low, medium, high, critical",
            s
        )
    })
}

fn main() {
    let cli = Cli::parse();

    // Validate the target path exists
    if !cli.path.exists() {
        eprintln!(
            "Error: path '{}' does not exist.",
            cli.path.display()
        );
        process::exit(2);
    }

    // Build scan configuration
    let config = ScanConfig {
        min_severity: cli.min_severity,
        output_format: cli.format,
        quiet: cli.quiet,
    };

    // Run the scan
    let scan_report = aiguard::run_scan(&cli.path, &config);

    // Print the report
    report::print_report(&scan_report, config.output_format, config.quiet);

    // Exit code: 1 if critical or high findings, 0 otherwise
    if scan_report.summary.critical > 0 || scan_report.summary.high > 0 {
        process::exit(1);
    }
}
