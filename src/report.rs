// report.rs — Output formatting for the AIGuard scanner.
//
// Handles both human-readable terminal output (with colors, box-drawing
// characters, severity indicators, and a summary table) and machine-readable
// JSON output. Terminal mode uses the `colored` crate for ANSI colors and
// groups findings by severity level for quick triage.

use colored::Colorize;

use crate::finding::{Finding, ScanReport, Severity};

/// Output format selection for scan results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Terminal,
    Json,
}

/// Renders the scan report in the requested format and writes it to stdout.
pub fn print_report(report: &ScanReport, format: OutputFormat, quiet: bool) {
    match format {
        OutputFormat::Terminal => print_terminal(report, quiet),
        OutputFormat::Json => print_json(report),
    }
}

/// Renders the scan report as pretty-printed JSON to stdout.
fn print_json(report: &ScanReport) {
    match serde_json::to_string_pretty(report) {
        Ok(json) => println!("{}", json),
        Err(e) => eprintln!("Error serializing report to JSON: {}", e),
    }
}

/// Renders the scan report as colored, human-readable terminal output.
fn print_terminal(report: &ScanReport, quiet: bool) {
    if !quiet {
        print_banner();
        println!(
            "  {} {}\n",
            "Scanning:".dimmed(),
            report.target.bold()
        );
    }

    if report.findings.is_empty() {
        println!(
            "  {}  No security findings detected.\n",
            "✓".green().bold()
        );
        if !quiet {
            print_summary(report);
        }
        return;
    }

    // Group findings by severity (Critical first)
    let severity_order = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ];

    for severity in &severity_order {
        let group: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.severity == *severity)
            .collect();

        if group.is_empty() {
            continue;
        }

        // Section header
        let header = format!(" {} ", severity);
        let colored_header = match severity {
            Severity::Critical => header.on_red().white().bold(),
            Severity::High => header.on_truecolor(255, 140, 0).white().bold(),
            Severity::Medium => header.on_yellow().black().bold(),
            Severity::Low => header.on_blue().white().bold(),
        };
        println!("  {}", colored_header);
        println!();

        for finding in &group {
            print_finding(finding);
        }
    }

    if !quiet {
        print_summary(report);
    }
}

/// Prints the AIGuard banner header.
fn print_banner() {
    println!();
    println!(
        "  {}",
        "╭──────────────────────────────────────────────────────────╮"
            .dimmed()
    );
    println!(
        "  {}  {}{}",
        "│".dimmed(),
        "🛡  AIGuard v0.1.0".bold(),
        "                                       │".dimmed()
    );
    println!(
        "  {}  {}{}",
        "│".dimmed(),
        "AI-Generated Code Security Scanner".dimmed(),
        "                      │".dimmed()
    );
    println!(
        "  {}",
        "╰──────────────────────────────────────────────────────────╯"
            .dimmed()
    );
    println!();
}

/// Prints a single finding with its location, code snippet, and remediation.
fn print_finding(finding: &Finding) {
    let severity_icon = match finding.severity {
        Severity::Critical => "✗".red().bold(),
        Severity::High => "✗".truecolor(255, 140, 0).bold(),
        Severity::Medium => "⚠".yellow().bold(),
        Severity::Low => "ℹ".blue().bold(),
    };

    let id_colored = match finding.severity {
        Severity::Critical => finding.id.red().bold(),
        Severity::High => finding.id.truecolor(255, 140, 0).bold(),
        Severity::Medium => finding.id.yellow().bold(),
        Severity::Low => finding.id.blue().bold(),
    };

    println!(
        "    {} {} {}",
        severity_icon,
        id_colored,
        finding.title.bold()
    );

    let location_str = format!(
        "{}:{}:{}",
        finding.location.file.display(),
        finding.location.line,
        finding.location.column
    );
    println!(
        "    {}  {}",
        "├─ File:".dimmed(),
        location_str.cyan()
    );
    println!(
        "    {}  {}",
        "├─ Code:".dimmed(),
        finding.location.snippet.dimmed()
    );

    // Truncate remediation for display (first sentence)
    let fix_display = truncate_to_sentence(&finding.remediation, 100);
    println!(
        "    {}   {}",
        "└─ Fix:".dimmed(),
        fix_display.green()
    );
    println!();
}

/// Prints the summary table with aggregate statistics and pass/fail result.
fn print_summary(report: &ScanReport) {
    let s = &report.summary;

    println!(
        "  {}",
        "══════════════════════════════════════════════════════════════"
            .dimmed()
    );
    println!("    {}", "Summary".bold());
    println!(
        "  {}",
        "──────────────────────────────────────────────────────────────"
            .dimmed()
    );
    println!(
        "    Files scanned:  {:<10} {}  {}",
        s.files_scanned.to_string().bold(),
        "Critical:".dimmed(),
        colorize_count(s.critical, Severity::Critical)
    );
    println!(
        "    Files skipped:  {:<10} {}  {}",
        s.files_skipped.to_string().dimmed(),
        "High:    ".dimmed(),
        colorize_count(s.high, Severity::High)
    );
    println!(
        "    Total findings: {:<10} {}  {}",
        s.total_findings.to_string().bold(),
        "Medium:  ".dimmed(),
        colorize_count(s.medium, Severity::Medium)
    );
    println!(
        "    Scan time:      {:<10} {}  {}",
        format!("{}ms", s.scan_duration_ms).dimmed(),
        "Low:     ".dimmed(),
        colorize_count(s.low, Severity::Low)
    );
    println!(
        "  {}",
        "══════════════════════════════════════════════════════════════"
            .dimmed()
    );

    // Pass/Fail verdict
    if s.critical > 0 || s.high > 0 {
        println!(
            "    {}",
            format!(
                "Result: FAIL ({} critical, {} high findings)",
                s.critical, s.high
            )
            .red()
            .bold()
        );
    } else if s.medium > 0 {
        println!(
            "    {}",
            format!("Result: WARN ({} medium findings)", s.medium)
                .yellow()
                .bold()
        );
    } else {
        println!("    {}", "Result: PASS".green().bold());
    }

    println!(
        "  {}",
        "══════════════════════════════════════════════════════════════"
            .dimmed()
    );
    println!();
}

/// Colorizes a finding count based on its severity level.
fn colorize_count(count: usize, severity: Severity) -> String {
    let s = count.to_string();
    if count == 0 {
        return s.dimmed().to_string();
    }
    match severity {
        Severity::Critical => s.red().bold().to_string(),
        Severity::High => s.truecolor(255, 140, 0).bold().to_string(),
        Severity::Medium => s.yellow().bold().to_string(),
        Severity::Low => s.blue().to_string(),
    }
}

/// Truncates text to approximately `max_len` characters, cutting at a
/// sentence boundary (period) if possible.
fn truncate_to_sentence(text: &str, max_len: usize) -> String {
    if text.len() <= max_len {
        return text.to_string();
    }
    // Try to cut at the last period before max_len
    if let Some(period_pos) = text[..max_len].rfind('.') {
        return text[..=period_pos].to_string();
    }
    // Fall back to hard truncation
    format!("{}...", &text[..max_len])
}
