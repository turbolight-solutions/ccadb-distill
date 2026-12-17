use std::fmt;
use std::fs;
use std::path::Path;

use anyhow::Context;

use crate::emit::{BUILD_REPORT_FILE, BuildReport};
use crate::options::Percent;
use crate::previous::Published;

pub const MIN_PEM_COVERAGE: f64 = 0.995;
pub const MAX_STATUS_MISMATCHES: usize = 5;

#[derive(Debug, Clone, PartialEq)]
pub enum GateFailure {
    Shrink {
        previous: usize,
        current: usize,
        max_shrink: Percent,
    },
    PemCoverage {
        with_pem: usize,
        rows: usize,
    },
    RootCoverage {
        report: String,
        rows: usize,
    },
    StatusMismatches {
        rows: usize,
    },
}

impl fmt::Display for GateFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shrink {
                previous,
                current,
                max_shrink,
            } => write!(
                f,
                "shrink gate: {current} rows against {previous} published, more than {max_shrink} fewer"
            ),
            Self::PemCoverage { with_pem, rows } => write!(
                f,
                "PEM coverage gate: only {with_pem} of {rows} records have a PEM (need {}%)",
                MIN_PEM_COVERAGE * 100.0
            ),
            Self::RootCoverage { report, rows } => write!(
                f,
                "root coverage gate: none of the {rows} certificates in {report} match a root record"
            ),
            Self::StatusMismatches { rows } => write!(
                f,
                "root coverage gate: {rows} status mismatches (at most {MAX_STATUS_MISMATCHES} allowed)"
            ),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub struct GatesFailed(pub Vec<GateFailure>);

impl fmt::Display for GatesFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} publish gate(s) failed; nothing will be published:",
            self.0.len()
        )?;
        self.0
            .iter()
            .try_for_each(|failure| writeln!(f, "  - {failure}"))
    }
}

pub fn check(
    report: &BuildReport,
    previous_rows: Option<usize>,
    max_shrink: Percent,
) -> Vec<GateFailure> {
    let stats = &report.stats;
    let mut failures = Vec::new();

    if let Some(previous) = previous_rows {
        let floor = previous as f64 * (1.0 - max_shrink.fraction());
        if (stats.rows as f64) < floor {
            failures.push(GateFailure::Shrink {
                previous,
                current: stats.rows,
                max_shrink,
            });
        }
    }

    if stats.rows == 0 || (stats.rows_with_pem as f64) < stats.rows as f64 * MIN_PEM_COVERAGE {
        failures.push(GateFailure::PemCoverage {
            with_pem: stats.rows_with_pem,
            rows: stats.rows,
        });
    }

    failures.extend(
        stats
            .root_store_reports
            .iter()
            .filter(|(_, coverage)| coverage.matched_roots == 0)
            .map(|(report, coverage)| GateFailure::RootCoverage {
                report: report.clone(),
                rows: coverage.rows,
            }),
    );

    if stats.status_mismatch_rows > MAX_STATUS_MISMATCHES {
        failures.push(GateFailure::StatusMismatches {
            rows: stats.status_mismatch_rows,
        });
    }
    failures
}

pub fn validate(
    out_dir: &Path,
    previous_dir: Option<&Path>,
    max_shrink: Percent,
) -> anyhow::Result<()> {
    let path = out_dir.join(BUILD_REPORT_FILE);
    let bytes = fs::read(&path)
        .with_context(|| format!("reading {}; run `build` first", path.display()))?;
    let report: BuildReport =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    let previous_rows = match previous_dir {
        Some(dir) => Published::load(dir)?.map(|published| published.row_count),
        None => None,
    };
    if previous_rows.is_none() {
        tracing::warn!("no previously published CSV; skipping the shrink gate");
    }
    let failures = check(&report, previous_rows, max_shrink);
    if failures.is_empty() {
        tracing::info!(rows = report.stats.rows, "all publish gates passed");
        Ok(())
    } else {
        Err(GatesFailed(failures).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::ApiOutcome;
    use crate::join::{JoinStats, ReportCoverage};
    use crate::model::RecordSource;
    use std::collections::BTreeMap;

    fn report(rows: usize, rows_with_pem: usize, matched: usize, mismatches: usize) -> BuildReport {
        BuildReport {
            fetched_on: "2026-12-10".into(),
            records_source: RecordSource::V5,
            api: ApiOutcome::NotScheduled,
            ev_checked_on: None,
            ev_last_changed: None,
            stats: JoinStats {
                rows,
                rows_with_pem,
                status_mismatch_rows: mismatches,
                root_store_reports: BTreeMap::from([(
                    "AppleSMIME".to_owned(),
                    ReportCoverage {
                        rows: 91,
                        matched_roots: matched,
                    },
                )]),
                anomalies: BTreeMap::new(),
            },
            diff: None,
        }
    }

    fn two_percent() -> Percent {
        "2%".parse().unwrap()
    }

    #[test]
    fn healthy_build_passes() {
        assert!(check(&report(10470, 10455, 91, 0), Some(10470), two_percent()).is_empty());
    }

    #[test]
    fn shrink_beyond_limit_fails() {
        let failures = check(&report(10000, 10000, 91, 0), Some(10470), two_percent());
        assert!(matches!(failures.as_slice(), [GateFailure::Shrink { .. }]));
        assert!(check(&report(10261, 10261, 91, 0), Some(10470), two_percent()).is_empty());
    }

    #[test]
    fn low_pem_coverage_fails() {
        let failures = check(&report(10470, 10400, 91, 0), None, two_percent());
        assert!(matches!(
            failures.as_slice(),
            [GateFailure::PemCoverage { .. }]
        ));
    }

    #[test]
    fn unmatched_report_and_status_mismatches_fail() {
        let failures = check(&report(10470, 10470, 0, 6), None, two_percent());
        assert_eq!(failures.len(), 2);
    }
}
