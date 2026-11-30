use serde_json::Value;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let task = env::args().nth(1).unwrap_or_else(|| "help".to_owned());
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let result = match task.as_str() {
        "security" => security(root),
        "coverage" => coverage(root),
        "ci" => security(root).and_then(|()| coverage(root)),
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        other => Err(format!("unknown task `{other}`; run `cargo xtask help`")),
    };
    if let Err(error) = result {
        eprintln!("xtask: {error}");
        std::process::exit(1);
    }
}

fn print_help() {
    println!(
        "Usage: cargo xtask <task>\n\nTasks:\n  security  Run cargo-deny and cargo-audit\n  coverage  Run workspace tests and require 100% file, line, and region coverage\n  ci        Run security and coverage gates"
    );
}

fn security(root: &Path) -> Result<(), String> {
    run_cargo(root, &["deny", "check", "advisories", "bans", "sources"])?;
    run_cargo(root, &["audit", "--file", "Cargo.lock"])
}

fn coverage(root: &Path) -> Result<(), String> {
    let report_path = PathBuf::from("target/llvm-cov/coverage.json");
    let report_absolute_path = root.join(&report_path);
    if let Some(parent) = report_absolute_path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }

    run_cargo(
        root,
        &[
            "llvm-cov",
            "--workspace",
            "--json",
            "--output-path",
            report_path
                .to_str()
                .ok_or("coverage output path is not UTF-8")?,
            "--ignore-filename-regex",
            "(^|/)xtask/",
        ],
    )?;

    let report = fs::read_to_string(&report_absolute_path)
        .map_err(|error| format!("could not read coverage report: {error}"))?;
    let failures = report_coverage_failures(&report)?;

    if failures.is_empty() {
        println!(
            "Coverage gate passed: every instrumented workspace source file has 100% line and region coverage."
        );
        Ok(())
    } else {
        eprintln!("Coverage gate failed (requires 100% per file):");
        for failure in failures {
            eprintln!("  - {failure}");
        }
        Err("coverage is below the required 100% threshold".to_owned())
    }
}

fn run_cargo(root: &Path, arguments: &[&str]) -> Result<(), String> {
    let status = Command::new("cargo")
        .args(arguments)
        .current_dir(root)
        .status()
        .map_err(|error| format!("could not start `cargo {}`: {error}", arguments.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "`cargo {}` failed with {status}",
            arguments.join(" ")
        ))
    }
}

fn report_coverage_failures(report: &str) -> Result<Vec<String>, String> {
    let json: Value = serde_json::from_str(report)
        .map_err(|error| format!("invalid llvm-cov JSON report: {error}"))?;
    let data = json["data"]
        .as_array()
        .ok_or("llvm-cov JSON report has no `data` array")?;
    let mut failures = Vec::new();
    let mut file_count = 0usize;

    for entry in data {
        let files = entry["files"]
            .as_array()
            .ok_or("llvm-cov JSON report entry has no `files` array")?;
        for file in files {
            let filename = file["filename"]
                .as_str()
                .ok_or("llvm-cov file entry has no filename")?;
            let summary = &file["summary"];
            check_metric(&mut failures, filename, "lines", &summary["lines"])?;
            check_metric(&mut failures, filename, "regions", &summary["regions"])?;
            file_count += 1;
        }
    }
    if file_count == 0 {
        return Err("llvm-cov report contains no source files".to_owned());
    }
    Ok(failures)
}

fn check_metric(
    failures: &mut Vec<String>,
    filename: &str,
    metric_name: &str,
    metric: &Value,
) -> Result<(), String> {
    let covered = metric["covered"]
        .as_u64()
        .ok_or_else(|| format!("{filename}: missing {metric_name}.covered count"))?;
    let count = metric["count"]
        .as_u64()
        .ok_or_else(|| format!("{filename}: missing {metric_name}.count"))?;
    if count == 0 || covered != count {
        failures.push(format!(
            "{filename}: {metric_name} coverage is {covered}/{count}, expected 100%"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_requires_all_lines_and_regions_for_each_file() {
        let report = r#"{
            "data": [{
                "files": [{
                    "filename": "src/lib.rs",
                    "summary": {
                        "lines": {"count": 2, "covered": 2},
                        "regions": {"count": 3, "covered": 3}
                    }
                }]
            }]
        }"#;
        assert!(report_coverage_failures(report).unwrap().is_empty());
    }

    #[test]
    fn coverage_fails_for_uncovered_lines_or_regions() {
        let report = r#"{
            "data": [{
                "files": [{
                    "filename": "src/lib.rs",
                    "summary": {
                        "lines": {"count": 2, "covered": 1},
                        "regions": {"count": 3, "covered": 2}
                    }
                }]
            }]
        }"#;
        let failures = report_coverage_failures(report).unwrap();
        assert_eq!(failures.len(), 2);
        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("lines coverage"))
        );
        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("regions coverage"))
        );
    }

    #[test]
    fn rejects_empty_or_malformed_coverage_reports() {
        assert!(report_coverage_failures("not json").is_err());
        assert!(report_coverage_failures(r#"{"data":[{"files":[]}]}"#).is_err());
    }
}
