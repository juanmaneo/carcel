use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use xtask::coverage::{self, CoverageError, CoverageReport, FileCoverage, Span};

/// Writes a source fixture and returns its path, which is what llvm-cov reports.
fn source_file(name: &str, text: &str) -> String {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("coverage_gate");
    fs::create_dir_all(&directory).expect("the fixture directory should be creatable");
    let path = directory.join(name);
    fs::write(&path, text).expect("the fixture source should be writable");
    path.to_str()
        .expect("fixture paths should be UTF-8")
        .to_owned()
}

/// A `(start_line, start_column, end_line, end_column, count, kind)` region in file 0.
fn code(start_line: u64, start_column: u64, end_column: u64, count: u64) -> Value {
    json!([
        start_line,
        start_column,
        start_line,
        end_column,
        count,
        0,
        0,
        0
    ])
}

fn function(filenames: &[&str], regions: Vec<Value>) -> Value {
    json!({ "name": "function", "filenames": filenames, "regions": regions })
}

fn export(files: &[&str], functions: Vec<Value>) -> String {
    let files: Vec<Value> = files
        .iter()
        .map(|name| json!({ "filename": name }))
        .collect();
    json!({ "data": [{ "files": files, "functions": functions }] }).to_string()
}

fn analyze_single_file(path: &str, regions: Vec<Value>) -> FileCoverage {
    let report = coverage::analyze(&export(&[path], vec![function(&[path], regions)]))
        .expect("a well-formed single-file report should be analyzed");
    report
        .files
        .into_iter()
        .next()
        .expect("the single measured file should be present in the analysis")
}

#[test]
fn fully_covered_source_passes_the_gate() {
    let path = source_file("fully_covered.rs", "fn a() {\n    work();\n}\n");
    let report = coverage::analyze(&export(
        &[&path],
        vec![function(&[&path], vec![code(2, 5, 12, 3)])],
    ))
    .expect("a covered report should be analyzed");

    assert_eq!(
        report.missed_items(),
        0,
        "a fully covered file should pass the gate"
    );
    assert_eq!(
        report.files[0].covered_lines, 1,
        "the executed line should count as covered"
    );
    assert_eq!(
        report.files[0].covered_regions, 1,
        "the executed region should count as covered"
    );
}

#[test]
fn uncovered_region_is_reported_with_its_line_and_column() {
    let path = source_file("uncovered.rs", "fn a() {\n    work();\n}\n");
    let file = analyze_single_file(&path, vec![code(2, 5, 12, 0)]);

    assert_eq!(
        file.missed_regions,
        vec![Span {
            start_line: 2,
            start_column: 5,
            end_line: 2,
            end_column: 12,
        }],
        "the uncovered region should be reported at its start position"
    );
    assert_eq!(
        file.missed_lines,
        vec![2],
        "a line whose only region is uncovered should be reported as missed"
    );
    assert_eq!(file.covered_regions, 0, "no region should count as covered");
}

#[test]
fn reasoned_marker_on_the_line_excludes_an_uncovered_region() {
    let path = source_file(
        "marker_same_line.rs",
        "fn a() {\n    value.unwrap(); // coverage-unreachable: the value is always Some\n}\n",
    );
    let file = analyze_single_file(&path, vec![code(2, 5, 17, 0)]);

    assert!(
        file.missed_regions.is_empty(),
        "a region with a reasoned marker should not be reported as missed"
    );
    assert!(
        file.missed_lines.is_empty(),
        "a line whose only uncovered region is excluded should not be reported as missed"
    );
    assert_eq!(
        file.excluded_lines, 1,
        "the excluded line should be counted separately"
    );
    assert_eq!(
        file.exclusions.len(),
        1,
        "the exclusion should be kept for the report"
    );
    assert_eq!(
        file.exclusions[0].reason, "the value is always Some",
        "the exclusion should keep its reason"
    );
}

#[test]
fn reasoned_marker_on_the_line_above_excludes_an_uncovered_region() {
    let path = source_file(
        "marker_line_above.rs",
        "fn a() {\n    // coverage-unreachable: only after 2^64 calls\n    next();\n}\n",
    );
    let file = analyze_single_file(&path, vec![code(3, 5, 11, 0)]);

    assert!(
        file.missed_regions.is_empty(),
        "a marker on the line above should exclude the region below it"
    );
    assert_eq!(
        file.exclusions[0].reason, "only after 2^64 calls",
        "the reason from the line above should be kept"
    );
}

#[test]
fn marker_without_a_reason_does_not_exclude_a_region() {
    let path = source_file(
        "marker_no_reason.rs",
        "fn a() {\n    value.unwrap(); // coverage-unreachable:\n}\n",
    );
    let file = analyze_single_file(&path, vec![code(2, 5, 17, 0)]);

    assert_eq!(
        file.missed_regions.len(),
        1,
        "a marker without a reason must not hide an uncovered region"
    );
    assert!(
        file.exclusions.is_empty(),
        "a marker without a reason must not produce an exclusion"
    );
}

#[test]
fn a_region_on_the_first_line_has_no_line_above_to_check() {
    let path = source_file("first_line.rs", "value.unwrap();\n");
    let file = analyze_single_file(&path, vec![code(1, 1, 14, 0)]);

    assert_eq!(
        file.missed_regions.len(),
        1,
        "a region on line 1 with no marker should be reported as missed"
    );
}

#[test]
fn a_span_is_covered_when_any_monomorphized_instance_runs_it() {
    let path = source_file("generic.rs", "fn a() {\n    work();\n}\n");
    let report = coverage::analyze(&export(
        &[&path],
        vec![
            function(&[&path], vec![code(2, 5, 12, 0)]),
            function(&[&path], vec![code(2, 5, 12, 4)]),
        ],
    ))
    .expect("two instances of one span should be analyzed");

    assert_eq!(
        report.missed_items(),
        0,
        "one executed instance should cover a span shared by all instances"
    );
    assert_eq!(
        report.files[0].total_regions, 1,
        "instances of one span should count once"
    );
}

#[test]
fn a_line_is_covered_when_one_region_on_it_runs_but_the_other_region_is_still_missed() {
    let path = source_file("two_regions.rs", "fn a() {\n    a(); b();\n}\n");
    let file = analyze_single_file(&path, vec![code(2, 5, 9, 1), code(2, 12, 16, 0)]);

    assert_eq!(
        file.missed_regions.len(),
        1,
        "the uncovered region should still fail the region gate"
    );
    assert!(
        file.missed_lines.is_empty(),
        "a line with an executed region should not be reported as a missed line"
    );
}

#[test]
fn non_code_regions_are_not_measured() {
    let path = source_file("gap.rs", "fn a() {\n    work();\n}\n");
    let file = analyze_single_file(&path, vec![json!([2, 5, 2, 12, 0, 0, 0, 3])]);

    assert_eq!(
        file.total_regions, 0,
        "gap regions should not count toward the region metric"
    );
    assert_eq!(
        file.missed_regions.len(),
        0,
        "gap regions should never be missed"
    );
}

#[test]
fn regions_in_files_outside_the_report_are_ignored() {
    let path = source_file("measured.rs", "fn a() {\n    work();\n}\n");
    let report = coverage::analyze(&export(
        &[&path],
        vec![function(&["ignored/other.rs"], vec![code(2, 5, 12, 0)])],
    ))
    .expect("regions in unmeasured files should not fail the analysis");

    assert_eq!(
        report.missed_items(),
        0,
        "an uncovered region in an unmeasured file should not fail the gate"
    );
}

#[test]
fn malformed_json_is_an_invalid_report_error() {
    assert!(
        matches!(
            coverage::analyze("not json"),
            Err(CoverageError::InvalidReport(_))
        ),
        "malformed JSON should be reported as an invalid report"
    );
}

#[test]
fn report_without_source_files_is_rejected() {
    assert!(
        matches!(
            coverage::analyze(r#"{"data":[{"files":[],"functions":[]}]}"#),
            Err(CoverageError::NoSourceFiles)
        ),
        "a report that measures nothing should be rejected"
    );
}

#[test]
fn region_with_a_dangling_file_index_is_rejected() {
    let path = source_file("dangling.rs", "fn a() {\n    work();\n}\n");
    let result = coverage::analyze(&export(
        &[&path],
        vec![function(&[], vec![code(2, 5, 12, 1)])],
    ));

    assert!(
        matches!(result, Err(CoverageError::UnknownFileId)),
        "a region whose file index is not listed by its function should be rejected"
    );
}

#[test]
fn unreadable_source_is_reported_with_its_path() {
    let result = coverage::analyze(&export(&["does/not/exist.rs"], vec![]));

    assert!(
        matches!(result, Err(CoverageError::SourceUnreadable { ref path, .. }) if path == "does/not/exist.rs"),
        "a measured source that cannot be read should be reported with its path"
    );
}

#[test]
fn missed_items_count_lines_and_regions_across_files() {
    let report = CoverageReport {
        files: vec![FileCoverage {
            path: "src/lib.rs".to_owned(),
            covered_lines: 0,
            missed_lines: vec![2, 3],
            excluded_lines: 0,
            covered_regions: 0,
            total_regions: 1,
            missed_regions: vec![Span {
                start_line: 2,
                start_column: 1,
                end_line: 2,
                end_column: 2,
            }],
            exclusions: vec![],
        }],
    };

    assert_eq!(
        report.missed_items(),
        3,
        "missed lines and missed regions should both count toward the threshold"
    );
}
