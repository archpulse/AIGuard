use aiguard::rules::load_rules;
use regex::Regex;
use serde_json::Value;
use std::fs;

#[test]
fn test_all_401_rules_match_vulnerable_strings() {
    let rules = load_rules();
    
    // Read the test cases JSON
    let cases_str = fs::read_to_string("tests/test_cases.json").expect("Failed to read test_cases.json");
    let test_cases: Value = serde_json::from_str(&cases_str).expect("Failed to parse JSON");

    // Ensure we have exact rule counts
    assert_eq!(rules.len(), 402, "Expected exactly 402 rules in the engine");

    let mut failed_rules = Vec::new();

    for rule in rules {
        let vulnerable_string = test_cases.get(&rule.id)
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("No test case found for rule ID: {}", rule.id));

        let regex_res = Regex::new(&rule.pattern);
        if let Err(e) = regex_res {
            failed_rules.push(format!("Invalid regex for {}: {}", rule.id, e));
            continue;
        }
        let regex = regex_res.unwrap();

        if !regex.is_match(vulnerable_string) {
            failed_rules.push(format!(
                "Rule: {} failed.\n  Pattern: {}\n  String:  {}",
                rule.id, rule.pattern, vulnerable_string
            ));
        }
    }

    if !failed_rules.is_empty() {
        panic!("{} rules failed to match their target strings:\n\n{}", failed_rules.len(), failed_rules.join("\n\n"));
    }
}
