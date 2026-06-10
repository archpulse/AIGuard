// lib.rs — Public API and scan orchestration for the AIGuard library.
//
// This is the main entry point for programmatic usage. It ties together the
// scanner (file discovery), rules (detection definitions), engine (pattern
// matching), and report (output formatting) modules into a single run_scan()
// function that takes a path and config, and returns a complete ScanReport.

pub mod engine;
pub mod finding;
pub mod report;
pub mod rules;
pub mod scanner;

use std::path::Path;
use std::time::Instant;

use finding::{Finding, ScanReport, ScanSummary, Severity};
use report::OutputFormat;

/// Configuration for a scan operation.
pub struct ScanConfig {
    /// Minimum severity level to include in the report.
    /// Findings below this threshold are filtered out.
    pub min_severity: Severity,

    /// Output format for the report.
    pub output_format: OutputFormat,

    /// If true, suppress the banner and summary decorations.
    pub quiet: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            min_severity: Severity::Low,
            output_format: OutputFormat::Terminal,
            quiet: false,
        }
    }
}

/// Runs a complete security scan on the given path (file or directory).
///
/// This is the main orchestration function that:
/// 1. Discovers all scannable files under the path
/// 2. Compiles the built-in detection rules
/// 3. Scans each file against all rules
/// 4. Filters findings by minimum severity
/// 5. Sorts findings by severity (critical first)
/// 6. Builds and returns the complete ScanReport
pub fn run_scan(target: &Path, config: &ScanConfig) -> ScanReport {
    let start = Instant::now();

    // Phase 1: Discover files
    let (files, skipped) = scanner::discover_files(target);

    // Phase 2: Compile rules
    let rule_defs = rules::load_rules();
    let compiled_rules = engine::compile_rules(&rule_defs);

    // Phase 3: Scan all files
    let mut all_findings: Vec<Finding> = Vec::new();

    for file_entry in &files {
        // Compute a display path relative to the scan target for cleaner output
        let display_path = if target.is_dir() {
            file_entry
                .path
                .strip_prefix(target)
                .unwrap_or(&file_entry.path)
        } else {
            file_entry.path.as_path()
        };

        let findings =
            engine::scan_content(&file_entry.content, &file_entry.path, display_path, &compiled_rules);
        all_findings.extend(findings);
    }

    // Phase 4: Filter by minimum severity
    all_findings.retain(|f| f.severity >= config.min_severity);

    // Phase 5: Sort by severity (critical first), then by file and line
    all_findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.line.cmp(&b.location.line))
    });

    // Phase 6: Build summary
    let duration = start.elapsed();
    let critical = all_findings.iter().filter(|f| f.severity == Severity::Critical).count();
    let high = all_findings.iter().filter(|f| f.severity == Severity::High).count();
    let medium = all_findings.iter().filter(|f| f.severity == Severity::Medium).count();
    let low = all_findings.iter().filter(|f| f.severity == Severity::Low).count();

    ScanReport {
        target: target.display().to_string(),
        summary: ScanSummary {
            files_scanned: files.len(),
            files_skipped: skipped,
            total_findings: all_findings.len(),
            critical,
            high,
            medium,
            low,
            scan_duration_ms: duration.as_millis(),
        },
        findings: all_findings,
    }
}
