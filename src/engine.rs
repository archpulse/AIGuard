// engine.rs — Pattern matching engine for the AIGuard scanner.
//
// Compiles rule definitions into regex patterns and applies them against
// file content line-by-line. Handles false positive suppression (test/example
// values), comment-line skipping for non-secret rules, once-per-file rule
// deduplication, and snippet truncation for safe display. This is the core
// analysis loop that produces Finding structs from raw file content.

use regex::Regex;
use std::collections::HashSet;
use std::path::Path;

use crate::finding::{Category, Finding, Location, Severity};
use crate::rules::RuleDefinition;

/// A rule with its regex pattern compiled and ready for matching.
pub struct CompiledRule {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub category: Category,
    pub pattern: Regex,
    pub file_pattern: Option<Regex>,
    pub remediation: String,
    pub once_per_file: bool,
}

/// Compiles a list of rule definitions into ready-to-use CompiledRule structs.
/// Rules with invalid regex patterns are silently skipped (this should not
/// happen with the built-in rules, but provides resilience for future
/// user-defined rules).
pub fn compile_rules(definitions: &[RuleDefinition]) -> Vec<CompiledRule> {
    definitions
        .iter()
        .filter_map(|def| {
            let pattern = match Regex::new(def.pattern) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Warning: failed to compile rule {}: {}", def.id, e);
                    return None;
                }
            };
            let file_pattern = def.file_pattern.and_then(|fp| match Regex::new(fp) {
                Ok(p) => Some(p),
                Err(e) => {
                    eprintln!(
                        "Warning: failed to compile file pattern for rule {}: {}",
                        def.id, e
                    );
                    None
                }
            });
            Some(CompiledRule {
                id: def.id.to_string(),
                title: def.title.to_string(),
                description: def.description.to_string(),
                severity: def.severity,
                category: def.category,
                pattern,
                file_pattern,
                remediation: def.remediation.to_string(),
                once_per_file: def.once_per_file,
            })
        })
        .collect()
}

/// Substrings that indicate a value is a placeholder, test fixture, or example.
/// When any of these appear on the matched line, the finding is suppressed
/// to reduce false positive noise.
const FALSE_POSITIVE_INDICATORS: &[&str] = &[
    "example",
    "sample",
    "dummy",
    "placeholder",
    "your_",
    "YOUR_",
    "<your",
    "CHANGEME",
    "change_me",
    "change-me",
    "INSERT_",
    "REPLACE_",
    "fixme",
    "fake",
    "mock",
    "template",
    "xxx",
    "000000",
    "abcdef",
    "123456",
];

/// Maximum length for the code snippet shown in findings.
/// Longer lines are truncated with "..." to keep output readable.
const MAX_SNIPPET_LEN: usize = 140;

/// Checks whether a matched line is likely a false positive (test data,
/// placeholder, or example value).
fn is_false_positive(line: &str) -> bool {
    let lower = line.to_lowercase();
    FALSE_POSITIVE_INDICATORS
        .iter()
        .any(|indicator| lower.contains(&indicator.to_lowercase()))
}

/// Checks whether a line is a code comment. Used to skip vulnerability
/// matches in comments (but NOT secret matches — real secrets in comments
/// are still a finding).
fn is_comment_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with('*')
        || trimmed.starts_with("<!--")
        || trimmed.starts_with("/*")
        || trimmed.starts_with("\"\"\"")
        || trimmed.starts_with("'''")
        || trimmed.starts_with("--")
}

/// Truncates a snippet to MAX_SNIPPET_LEN characters for safe display.
fn truncate_snippet(snippet: &str) -> String {
    if snippet.len() > MAX_SNIPPET_LEN {
        format!("{}...", &snippet[..MAX_SNIPPET_LEN])
    } else {
        snippet.to_string()
    }
}

/// Scans the content of a single file against all compiled rules.
///
/// Iterates line-by-line, applying each rule's regex pattern and filtering
/// out false positives and comment lines. Returns a vector of Finding structs
/// for all confirmed matches.
///
/// The `display_path` parameter controls how the file path appears in findings
/// (typically relative to the scan root for cleaner output).
pub fn scan_content(
    content: &str,
    file_path: &Path,
    display_path: &Path,
    rules: &[CompiledRule],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let file_path_str = file_path.to_string_lossy();

    // Track which once_per_file rules have already matched in this file
    let mut fired_once_rules: HashSet<String> = HashSet::new();

    for rule in rules {
        // Check if this rule applies to this file type
        if let Some(ref fp) = rule.file_pattern {
            if !fp.is_match(&file_path_str) {
                continue;
            }
        }

        for (line_idx, line) in content.lines().enumerate() {
            // Skip empty lines
            if line.trim().is_empty() {
                continue;
            }

            // Check if this once-per-file rule already fired
            if rule.once_per_file && fired_once_rules.contains(&rule.id) {
                break;
            }

            if !rule.pattern.is_match(line) {
                continue;
            }

            // False positive suppression
            if is_false_positive(line) {
                continue;
            }

            // Skip comments for non-secret rules (secrets in comments are still dangerous)
            if rule.category != Category::Secret && is_comment_line(line) {
                continue;
            }

            // Determine column position of the match
            let column = rule
                .pattern
                .find(line)
                .map(|m| m.start() + 1)
                .unwrap_or(1);

            let trimmed = line.trim();

            findings.push(Finding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                description: rule.description.clone(),
                severity: rule.severity,
                category: rule.category,
                location: Location {
                    file: display_path.to_path_buf(),
                    line: line_idx + 1,
                    column,
                    snippet: truncate_snippet(trimmed),
                },
                remediation: rule.remediation.clone(),
            });

            // Mark once-per-file rules as fired
            if rule.once_per_file {
                fired_once_rules.insert(rule.id.clone());
                break;
            }
        }
    }

    findings
}
