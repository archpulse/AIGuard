// finding.rs — Core types for security findings produced by the AIGuard scanner.
//
// Defines Severity levels (Low → Critical), finding Categories (Secret,
// Vulnerability, Dependency, Configuration), source Locations with code
// snippets, individual Findings, and the aggregate ScanReport structure.
// All types derive Serialize for JSON output support.

use serde::Serialize;
use std::fmt;
use std::path::PathBuf;

/// Severity level of a security finding, ordered from least to most severe.
/// The Ord derivation follows declaration order: Low < Medium < High < Critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Parses a severity from a user-provided string (case-insensitive).
    /// Returns None for unrecognized values.
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "low" | "l" => Some(Severity::Low),
            "medium" | "med" | "m" => Some(Severity::Medium),
            "high" | "h" => Some(Severity::High),
            "critical" | "crit" | "c" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Category grouping for findings. Each rule belongs to exactly one category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Category {
    Secret,
    Vulnerability,
    Dependency,
    Configuration,
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Category::Secret => write!(f, "SECRET"),
            Category::Vulnerability => write!(f, "VULNERABILITY"),
            Category::Dependency => write!(f, "DEPENDENCY"),
            Category::Configuration => write!(f, "CONFIGURATION"),
        }
    }
}

/// Precise source code location where a finding was detected.
#[derive(Debug, Clone, Serialize)]
pub struct Location {
    /// Relative or absolute file path
    pub file: PathBuf,
    /// 1-indexed line number
    pub line: usize,
    /// 1-indexed column where the match starts
    pub column: usize,
    /// The trimmed source line containing the match (may be truncated for display)
    pub snippet: String,
}

/// A single security finding detected by the scanner engine.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Rule identifier (e.g., "SEC-001", "VLN-003")
    pub id: String,
    /// Short human-readable title
    pub title: String,
    /// Detailed description of the security risk
    pub description: String,
    /// Severity level
    pub severity: Severity,
    /// Category grouping
    pub category: Category,
    /// Source code location
    pub location: Location,
    /// Actionable remediation guidance
    pub remediation: String,
}

/// Aggregate statistics for a completed scan.
#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub scan_duration_ms: u128,
}

/// The complete output of a scan operation, ready for display or serialization.
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    /// The scanned path (as provided by the user)
    pub target: String,
    /// Aggregate statistics
    pub summary: ScanSummary,
    /// All detected findings, sorted by severity (critical first)
    pub findings: Vec<Finding>,
}
