//! Per-file 100% line and region gate over `cargo llvm-cov --json` output.
//!
//! llvm-cov's per-file summary counts every monomorphized instance of a generic
//! function separately, so a source span that runs in one instance but not another
//! is reported as missed. This gate merges code regions by source span across all
//! instances: a span is covered when any instance executes it.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;

/// `llvm-cov` region kind for executable code. Gap, expansion and skipped regions are not counted.
const CODE_REGION: u8 = 0;

/// Marks a region that is structurally unreachable. It must be followed by `:` and a reason.
const EXCLUSION_MARKER: &str = "coverage-unreachable";

/// Failures while reading an llvm-cov report or the sources it names.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CoverageError {
    /// The report is not the `cargo llvm-cov --json` export format.
    #[error("invalid llvm-cov JSON report")]
    InvalidReport(#[from] serde_json::Error),
    /// The report lists no files, so nothing could be measured.
    #[error("llvm-cov report contains no source files")]
    NoSourceFiles,
    /// A code region names a file index that its function does not list.
    #[error("llvm-cov report refers to a file index that its function does not list")]
    UnknownFileId,
    /// A measured source file could not be read to find exclusion markers.
    #[error("could not read source file `{path}`")]
    SourceUnreadable {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Source span of one code region with 1-based lines and columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span {
    pub start_line: u64,
    pub start_column: u64,
    pub end_line: u64,
    pub end_column: u64,
}

impl fmt::Display for Span {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.start_line, self.start_column)
    }
}

/// An uncovered region that is excluded from the gate because of a reasoned marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exclusion {
    pub span: Span,
    pub reason: String,
}

/// Merged coverage of one source file.
#[derive(Debug, PartialEq, Eq)]
pub struct FileCoverage {
    pub path: String,
    /// Lines where a code region starts and at least one such region runs.
    pub covered_lines: usize,
    /// Lines where a code region starts, none runs, and at least one is not excluded.
    pub missed_lines: Vec<u64>,
    /// Lines where a code region starts and every uncovered region is excluded by a marker.
    pub excluded_lines: usize,
    pub covered_regions: usize,
    pub total_regions: usize,
    pub missed_regions: Vec<Span>,
    pub exclusions: Vec<Exclusion>,
}

/// Coverage of every measured file in the workspace.
#[derive(Debug, PartialEq, Eq)]
pub struct CoverageReport {
    pub files: Vec<FileCoverage>,
}

impl CoverageReport {
    /// Number of missed lines and regions; the gate passes only when this is zero.
    #[must_use]
    pub fn missed_items(&self) -> usize {
        self.files
            .iter()
            .map(|file| file.missed_lines.len() + file.missed_regions.len())
            .sum()
    }
}

/// Parses an llvm-cov JSON export and checks that every measured file is fully covered.
///
/// # Errors
///
/// Returns [`CoverageError::InvalidReport`] for malformed JSON, [`CoverageError::NoSourceFiles`]
/// when the export lists no files, [`CoverageError::UnknownFileId`] for a dangling file index,
/// and [`CoverageError::SourceUnreadable`] when a measured source file cannot be read.
pub fn analyze(report: &str) -> Result<CoverageReport, CoverageError> {
    let export: Export = serde_json::from_str(report)?;

    let mut spans_by_file: BTreeMap<&str, BTreeMap<Span, bool>> = BTreeMap::new();
    for data in &export.data {
        for file in &data.files {
            spans_by_file.entry(file.filename.as_str()).or_default();
        }
    }
    if spans_by_file.is_empty() {
        return Err(CoverageError::NoSourceFiles);
    }

    for data in &export.data {
        for function in &data.functions {
            for &(start_line, start_column, end_line, end_column, count, file_id, _, kind) in
                &function.regions
            {
                if kind != CODE_REGION {
                    continue;
                }
                let filename = function
                    .filenames
                    .get(file_id)
                    .ok_or(CoverageError::UnknownFileId)?;
                // Regions in files outside the measured set (such as ignored crates) are not part of the gate.
                let Some(spans) = spans_by_file.get_mut(filename.as_str()) else {
                    continue;
                };
                let span = Span {
                    start_line,
                    start_column,
                    end_line,
                    end_column,
                };
                *spans.entry(span).or_insert(false) |= count > 0;
            }
        }
    }

    let files = spans_by_file
        .iter()
        .map(|(&path, spans)| analyze_file(path, spans))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CoverageReport { files })
}

#[derive(Deserialize)]
struct Export {
    data: Vec<ExportData>,
}

#[derive(Deserialize)]
struct ExportData {
    files: Vec<ExportFile>,
    functions: Vec<ExportFunction>,
}

#[derive(Deserialize)]
struct ExportFile {
    filename: String,
}

/// `(start_line, start_column, end_line, end_column, count, file_id, expanded_id, kind)`.
type ExportRegion = (u64, u64, u64, u64, u64, usize, usize, u8);

#[derive(Deserialize)]
struct ExportFunction {
    filenames: Vec<String>,
    regions: Vec<ExportRegion>,
}

#[derive(Default)]
struct LineState {
    covered: bool,
    missed: bool,
}

fn analyze_file(path: &str, spans: &BTreeMap<Span, bool>) -> Result<FileCoverage, CoverageError> {
    let source = fs::read_to_string(path).map_err(|source| CoverageError::SourceUnreadable {
        path: path.to_owned(),
        source,
    })?;
    let texts: BTreeMap<u64, &str> = (1u64..).zip(source.lines()).collect();

    let mut lines: BTreeMap<u64, LineState> = BTreeMap::new();
    let mut missed_regions = Vec::new();
    let mut exclusions = Vec::new();
    for (&span, &covered) in spans {
        let line = lines.entry(span.start_line).or_default();
        if covered {
            line.covered = true;
            continue;
        }
        match exclusion_reason(&texts, span.start_line) {
            Some(reason) => exclusions.push(Exclusion { span, reason }),
            None => {
                line.missed = true;
                missed_regions.push(span);
            }
        }
    }

    let missed_lines = lines
        .iter()
        .filter(|(_, state)| state.missed && !state.covered)
        .map(|(&line, _)| line)
        .collect();
    Ok(FileCoverage {
        path: path.to_owned(),
        covered_lines: lines.values().filter(|state| state.covered).count(),
        missed_lines,
        excluded_lines: lines
            .values()
            .filter(|state| !state.covered && !state.missed)
            .count(),
        covered_regions: spans.values().filter(|&&covered| covered).count(),
        total_regions: spans.len(),
        missed_regions,
        exclusions,
    })
}

/// A region is excluded when its line, or the line above it, carries the marker with a reason.
fn exclusion_reason(texts: &BTreeMap<u64, &str>, line: u64) -> Option<String> {
    let above = line
        .checked_sub(1)
        .and_then(|number| texts.get(&number).copied());
    [texts.get(&line).copied(), above]
        .into_iter()
        .flatten()
        .find_map(marker_reason)
}

fn marker_reason(text: &str) -> Option<String> {
    let (_, rest) = text.split_once(EXCLUSION_MARKER)?;
    let reason = rest.trim_start_matches(':').trim();
    (!reason.is_empty()).then(|| reason.to_owned())
}
