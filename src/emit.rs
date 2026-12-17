use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::cache::{ApiOutcome, RawEntry, RawSet};
use crate::columns::{Column, output_header};
use crate::join::{JoinStats, Row};
use crate::model::RecordSource;
use crate::previous::Published;

pub const README_FILE: &str = "README.md";
pub const RELEASE_NOTES_FILE: &str = "RELEASE_NOTES.md";
pub const LICENSE_FILE: &str = "LICENSE";
pub const BUILD_REPORT_FILE: &str = "build-report.json";

const DATA_INTRO: &str = include_str!("../assets/data-intro.md");
const ATTRIBUTION: &str = include_str!("../assets/attribution.md");
pub const DATA_LICENSE: &str = include_str!("../assets/CDLA-Permissive-2.0.txt");

pub fn rendered(row: &Row) -> Vec<String> {
    row.record
        .values()
        .iter()
        .cloned()
        .chain(Column::ALL.iter().map(|column| match column {
            Column::Anomalies => row.anomaly_list(),
            _ => row.extra.get(column).cloned().unwrap_or_default(),
        }))
        .collect()
}

pub fn csv_bytes(rows: &[Row]) -> Result<Vec<u8>, csv::Error> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .quote_style(csv::QuoteStyle::Necessary)
        .from_writer(Vec::new());
    writer.write_record(output_header())?;
    for row in rows {
        writer.write_record(rendered(row))?;
    }
    writer
        .into_inner()
        .map_err(|error| csv::Error::from(error.into_error()))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diff {
    pub previous_rows: usize,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub added_columns: Vec<String>,
    pub removed_columns: Vec<String>,
}

pub fn diff(previous: &Published, rows: &[Row]) -> Diff {
    let header = output_header();
    let current: BTreeMap<&str, BTreeMap<&str, String>> = rows
        .iter()
        .map(|row| {
            (
                row.record.record_id(),
                header.iter().copied().zip(rendered(row)).collect(),
            )
        })
        .collect();
    let previous_ids: BTreeSet<&str> = previous.rows.keys().map(String::as_str).collect();
    let current_ids: BTreeSet<&str> = current.keys().copied().collect();
    let changed = current
        .iter()
        .filter(|(id, values)| {
            previous.rows.get(**id).is_some_and(|old| {
                let columns: BTreeSet<&str> = old
                    .keys()
                    .map(String::as_str)
                    .chain(values.keys().copied())
                    .collect();
                columns.into_iter().any(|column| {
                    old.get(column).map(String::as_str) != values.get(column).map(String::as_str)
                })
            })
        })
        .count();
    let previous_columns: BTreeSet<&str> = previous.header.iter().map(String::as_str).collect();
    let current_columns: BTreeSet<&str> = header.iter().copied().collect();
    Diff {
        previous_rows: previous.row_count,
        added: current_ids.difference(&previous_ids).count(),
        removed: previous_ids.difference(&current_ids).count(),
        changed,
        added_columns: current_columns
            .difference(&previous_columns)
            .map(|c| (*c).to_owned())
            .collect(),
        removed_columns: previous_columns
            .difference(&current_columns)
            .map(|c| (*c).to_owned())
            .collect(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildReport {
    pub fetched_on: String,
    pub records_source: RecordSource,
    pub api: ApiOutcome,
    pub ev_checked_on: Option<String>,
    pub ev_last_changed: Option<String>,
    pub stats: JoinStats,
    pub diff: Option<Diff>,
}

fn row_count(entry: &RawEntry) -> Option<usize> {
    if entry.name.ends_with(".json") {
        let page: serde_json::Value = serde_json::from_slice(&entry.body).ok()?;
        return page.get("Data")?.as_array().map(Vec::len);
    }
    let mut reader = csv::Reader::from_reader(entry.body.as_slice());
    reader.records().try_fold(0usize, |count, record| {
        record.ok().map(|_| count.saturating_add(1))
    })
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn thousands(count: usize) -> String {
    let digits = count.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

pub fn readme(report: &BuildReport, raw: &RawSet) -> String {
    format!(
        "# CCADB data {}\n\n{DATA_INTRO}\n## This build\n\n{}\n{ATTRIBUTION}",
        report.fetched_on,
        summary(report, raw)
    )
}

pub fn release_notes(report: &BuildReport, raw: &RawSet) -> String {
    format!(
        "# CCADB data {}\n\n{}\nData from the Common CA Database (CCADB), under CDLA-Permissive-2.0. See README.md. This is not a trust store.\n",
        report.fetched_on,
        summary(report, raw)
    )
}

fn summary(report: &BuildReport, raw: &RawSet) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "| Item | Value |\n| --- | --- |");
    let records = match report.records_source {
        RecordSource::Api => "The AllCertificateRecords API, compared with the V5 report",
        RecordSource::V5 => "The All Certificate Information (V5) report",
    };
    let _ = writeln!(md, "| Records from | {records} |");
    let api = match &report.api {
        ApiOutcome::Succeeded => "Downloaded".to_owned(),
        ApiOutcome::NotScheduled => "Not downloaded in this build".to_owned(),
        ApiOutcome::Failed { error } => format!("Failed ({})", cell(error)),
    };
    let _ = writeln!(md, "| API | {api} |");
    let ev = match (&report.ev_checked_on, &report.ev_last_changed) {
        (Some(checked), Some(changed)) => {
            format!("Downloaded {checked}. Newest `EV As Of` date: {changed}")
        }
        (Some(checked), None) => format!("Downloaded {checked}"),
        (None, Some(changed)) => {
            format!("Copied from the previous release. Newest `EV As Of` date: {changed}")
        }
        (None, None) => "No EV data yet".to_owned(),
    };
    let _ = writeln!(md, "| EV values | {ev} |");
    let _ = writeln!(
        md,
        "| Rows | {} ({} with a PEM) |",
        thousands(report.stats.rows),
        thousands(report.stats.rows_with_pem)
    );
    match &report.diff {
        Some(diff) => {
            let _ = writeln!(
                md,
                "| Changes | {} added, {} removed, {} changed since the previous release ({} rows) |",
                thousands(diff.added),
                thousands(diff.removed),
                thousands(diff.changed),
                thousands(diff.previous_rows)
            );
            if !diff.added_columns.is_empty() || !diff.removed_columns.is_empty() {
                let list = |columns: &[String]| {
                    if columns.is_empty() {
                        "none".to_owned()
                    } else {
                        columns
                            .iter()
                            .map(|column| format!("`{}`", cell(column)))
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                };
                let _ = writeln!(
                    md,
                    "| **Columns changed** | Added: {}. Removed: {}. |",
                    list(&diff.added_columns),
                    list(&diff.removed_columns)
                );
            }
        }
        None => {
            let _ = writeln!(md, "| Changes | No previous release to compare with |");
        }
    }

    let _ = writeln!(md, "\n## Anomalies\n");
    if report.stats.anomalies.is_empty() {
        let _ = writeln!(md, "None.");
    } else {
        let _ = writeln!(md, "The number of rows with each anomaly.\n");
        let _ = writeln!(md, "| Anomaly | Rows |\n| --- | ---: |");
        for (anomaly, count) in &report.stats.anomalies {
            let _ = writeln!(md, "| `{}` | {} |", cell(anomaly), thousands(*count));
        }
    }

    let _ = writeln!(md, "\n## Root store reports\n");
    let _ = writeln!(
        md,
        "| Report | Rows | Roots found in this file |\n| --- | ---: | ---: |"
    );
    for (name, coverage) in &report.stats.root_store_reports {
        let _ = writeln!(
            md,
            "| {name} | {} | {} |",
            coverage.rows, coverage.matched_roots
        );
    }

    let _ = writeln!(md, "\n## Sources\n");
    let _ = writeln!(md, "Every CCADB file downloaded for this build.\n");
    let _ = writeln!(
        md,
        "| File | Request | Downloaded (UTC) | HTTP status | Bytes | SHA-256 | Rows |\n| --- | --- | --- | ---: | ---: | --- | ---: |"
    );
    for entry in raw.all() {
        let meta = &entry.meta;
        let request = match &meta.request_body {
            Some(body) => format!("{} {} `{}`", meta.method, meta.url, cell(body)),
            None => format!("{} {}", meta.method, meta.url),
        };
        let fetched = meta
            .fetched_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        let rows = row_count(entry).map_or_else(|| "?".to_owned(), thousands);
        let _ = writeln!(
            md,
            "| {}/{} | {} | {fetched} | {} | {} | `{}` | {rows} |",
            entry.source.as_str(),
            entry.name,
            cell(&request),
            meta.status,
            thousands(usize::try_from(meta.size).unwrap_or(usize::MAX)),
            meta.sha256,
        );
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thousands_separators() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(10470), "10,470");
        assert_eq!(thousands(1234567), "1,234,567");
    }
}
