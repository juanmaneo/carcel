//! Development gates for the carcel workspace, run as `cargo xtask <task>`.

pub mod coverage;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

const COVERAGE_DIR: &str = "target/llvm-cov";
const COVERAGE_REPORT: &str = "coverage.json";
/// The xtask crate is the gate itself, so it is not measured.
const COVERAGE_IGNORE: &str = "(^|/)xtask/";

/// Failures of a development task.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum XtaskError {
    #[error("unknown task `{0}`; run `cargo xtask help`")]
    UnknownTask(String),
    #[error("could not locate the workspace root above the xtask crate")]
    WorkspaceRoot,
    #[error("path `{}` is not valid UTF-8", .0.display())]
    NonUtf8Path(PathBuf),
    #[error("could not access `{}`", .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("`cargo {command}` could not be started")]
    CommandStart {
        command: String,
        #[source]
        source: std::io::Error,
    },
    #[error("`cargo {command}` failed with {status}")]
    CommandFailed { command: String, status: ExitStatus },
    #[error(transparent)]
    Coverage(#[from] coverage::CoverageError),
    #[error("coverage is below 100%: {missed} missed line(s) or region(s)")]
    CoverageBelowThreshold { missed: usize },
}

/// Runs the named task against the workspace at `root`.
///
/// # Errors
///
/// Returns [`XtaskError::UnknownTask`] for an unknown task name, and the error of the
/// first failing step for a known task.
pub fn run(task: &str, root: &Path) -> Result<(), XtaskError> {
    match task {
        "security" => security(root),
        "coverage" => coverage(root),
        "ci" => security(root).and_then(|()| coverage(root)),
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        other => Err(XtaskError::UnknownTask(other.to_owned())),
    }
}

/// Returns the workspace root, which is the parent of the xtask crate directory.
///
/// # Errors
///
/// Returns [`XtaskError::WorkspaceRoot`] if the xtask manifest directory has no parent.
pub fn workspace_root() -> Result<&'static Path, XtaskError> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or(XtaskError::WorkspaceRoot)
}

fn print_help() {
    println!(
        "Usage: cargo xtask <task>\n\nTasks:\n  security  Run cargo-deny and cargo-audit\n  coverage  Run workspace tests and require 100% file, line, and region coverage\n  ci        Run security and coverage gates"
    );
}

fn security(root: &Path) -> Result<(), XtaskError> {
    run_cargo(root, &["deny", "check", "advisories", "bans", "sources"])?;
    run_cargo(root, &["audit", "--file", "Cargo.lock"])
}

fn coverage(root: &Path) -> Result<(), XtaskError> {
    let report_dir = root.join(COVERAGE_DIR);
    let report_path = report_dir.join(COVERAGE_REPORT);
    fs::create_dir_all(&report_dir).map_err(|source| XtaskError::Io {
        path: report_dir.clone(),
        source,
    })?;

    let report_arg = path_str(&report_path)?;
    run_cargo(
        root,
        &[
            "llvm-cov",
            "--workspace",
            "--json",
            "--output-path",
            report_arg,
            "--ignore-filename-regex",
            COVERAGE_IGNORE,
        ],
    )?;

    let json = fs::read_to_string(&report_path).map_err(|source| XtaskError::Io {
        path: report_path.clone(),
        source,
    })?;
    let report = coverage::analyze(&json)?;
    print_coverage(&report);

    match report.missed_items() {
        0 => Ok(()),
        missed => Err(XtaskError::CoverageBelowThreshold { missed }),
    }
}

fn print_coverage(report: &coverage::CoverageReport) {
    for file in &report.files {
        for line in &file.missed_lines {
            eprintln!("  - {}:{line}: line not covered", file.path);
        }
        for span in &file.missed_regions {
            eprintln!("  - {}:{span}: region not covered", file.path);
        }
    }
    for file in &report.files {
        for exclusion in &file.exclusions {
            println!(
                "  excluded {}:{}: {}",
                file.path, exclusion.span, exclusion.reason
            );
        }
    }

    let files = report.files.len();
    let lines: usize = report.files.iter().map(|file| file.covered_lines).sum();
    let line_total: usize = report
        .files
        .iter()
        .map(|file| file.covered_lines + file.missed_lines.len() + file.excluded_lines)
        .sum();
    let regions: usize = report.files.iter().map(|file| file.covered_regions).sum();
    let region_total: usize = report.files.iter().map(|file| file.total_regions).sum();
    let excluded: usize = report.files.iter().map(|file| file.exclusions.len()).sum();
    println!(
        "Coverage over {files} files: lines {lines}/{line_total}, regions {regions}/{region_total}, excluded {excluded} (coverage-unreachable)."
    );
}

fn path_str(path: &Path) -> Result<&str, XtaskError> {
    path.to_str()
        .ok_or_else(|| XtaskError::NonUtf8Path(path.to_path_buf()))
}

fn run_cargo(root: &Path, arguments: &[&str]) -> Result<(), XtaskError> {
    let command = arguments.join(" ");
    let status = Command::new("cargo")
        .args(arguments)
        .current_dir(root)
        .status()
        .map_err(|source| XtaskError::CommandStart {
            command: command.clone(),
            source,
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(XtaskError::CommandFailed { command, status })
    }
}
