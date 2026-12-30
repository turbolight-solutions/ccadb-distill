#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;

use ccadb_distill::build::build;
use ccadb_distill::validate::{GateFailure, check};
use common::*;

const ROOT_WITH_THREE_CASES: &str =
    "1435F225C5D252D7A21948CC3CE62AECFA88001E3DD72D1CC3555100EB372F93";

#[test]
fn api_day_snapshot() {
    let out = tempfile::tempdir().unwrap();
    build(&fixture_raw(), out.path(), None).unwrap();
    insta::assert_snapshot!(
        "csv",
        fs::read_to_string(out.path().join("ccadb-distill.csv")).unwrap()
    );
    insta::assert_snapshot!(
        "sources",
        fs::read_to_string(out.path().join("README.md")).unwrap()
    );
}

#[test]
fn api_day_rows_follow_the_join_rules() {
    let out = tempfile::tempdir().unwrap();
    let report = build(&fixture_raw(), out.path(), None).unwrap();
    let (header, rows) = read_csv(&out.path().join("ccadb-distill.csv"));
    assert_eq!(header.len(), 124);
    assert_eq!(rows.len(), 13);

    let actalis = row_by_id(&header, &rows, "A000073");
    assert_eq!(column(&header, actalis, "Record Source"), "api");
    assert_eq!(column(&header, actalis, "PEM Source"), "ccadb-year-report");
    assert_eq!(column(&header, actalis, "Apple EV Enabled"), "True");
    assert_eq!(
        column(&header, actalis, "Mozilla EV Policy OIDs"),
        "1.3.159.1.17.1"
    );
    assert_eq!(column(&header, actalis, "EV As Of"), "2026-12-07");
    assert_eq!(column(&header, actalis, "Anomalies"), "");
    assert!(column(&header, actalis, "Mozilla Use Cases").contains("TLS Server Authentication"));

    let intermediate = row_by_id(&header, &rows, "A003869");
    assert_eq!(column(&header, intermediate, "Apple EV Enabled"), "");
    assert_eq!(column(&header, intermediate, "Apple Use Cases"), "");
    assert_eq!(column(&header, intermediate, "EV As Of"), "2026-12-07");

    let no_pem = row_by_id(&header, &rows, "A003870");
    assert_eq!(column(&header, no_pem, "PEM Source"), "missing");
    assert_eq!(column(&header, no_pem, "X.509 Certificate (PEM)"), "");
    assert_eq!(column(&header, no_pem, "Anomalies"), "missing-pem");

    let certum_root = row_by_id(&header, &rows, "A010457");
    let certum_intermediate = row_by_id(&header, &rows, "A003934");
    assert_eq!(
        column(&header, certum_root, "Records With Same Fingerprint"),
        "2"
    );
    assert_eq!(
        column(&header, certum_root, "X.509 Certificate (PEM)"),
        column(&header, certum_intermediate, "X.509 Certificate (PEM)")
    );
    assert_eq!(
        column(&header, certum_root, "Anomalies"),
        "api-v5-diff:only-in-v5;duplicate-fingerprint"
    );

    let camerfirma = row_by_id(&header, &rows, "A004309");
    assert_eq!(column(&header, camerfirma, "Record Source"), "api");
    assert_eq!(
        column(&header, camerfirma, "Anomalies"),
        "api-v5-diff:only-in-api;issuer-not-found"
    );

    let issuers = "Verified Issuer SHA-256 Fingerprints";
    let fingerprint = |id| {
        column(
            &header,
            row_by_id(&header, &rows, id),
            "SHA-256 Fingerprint",
        )
    };
    let tuntrust_qualified = row_by_id(&header, &rows, "A007931");
    assert_eq!(
        column(&header, tuntrust_qualified, issuers),
        fingerprint("A006586")
    );
    assert_eq!(column(&header, tuntrust_qualified, "Anomalies"), "");
    let amazon_root = row_by_id(&header, &rows, "A002375");
    assert_eq!(
        column(&header, amazon_root, issuers),
        fingerprint("A000828")
    );
    let amazon_cross = row_by_id(&header, &rows, "A000828");
    assert_eq!(column(&header, amazon_cross, issuers), "");
    assert_eq!(
        column(&header, amazon_cross, "Anomalies"),
        "issuer-not-found"
    );
    assert_eq!(column(&header, no_pem, issuers), "");

    let failures = check(&report, None, "2%".parse().unwrap());
    assert!(
        matches!(
            failures.as_slice(),
            [GateFailure::PemCoverage {
                with_pem: 12,
                rows: 13
            }]
        ),
        "{failures:?}"
    );
}

#[test]
fn building_twice_gives_identical_bytes() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    build(&fixture_raw(), first.path(), None).unwrap();
    build(&fixture_raw(), second.path(), None).unwrap();
    for name in [
        "ccadb-distill.csv",
        "README.md",
        "RELEASE_NOTES.md",
        "build-report.json",
        "LICENSE",
    ] {
        assert_eq!(
            fs::read(first.path().join(name)).unwrap(),
            fs::read(second.path().join(name)).unwrap(),
            "{name}"
        );
    }
}

#[test]
fn v5_day_carries_ev_forward_and_reports_changes() {
    let published = tempfile::tempdir().unwrap();
    build(&fixture_raw(), published.path(), None).unwrap();

    let (dir, raw) = fixture_copy();
    set_summary(
        &raw,
        serde_json::json!({"outcome": "not-scheduled"}),
        "auto",
    );
    let out = dir.path().join("out");
    let report = build(&raw, &out, Some(published.path())).unwrap();
    let (header, rows) = read_csv(&out.join("ccadb-distill.csv"));

    assert_eq!(rows.len(), 12);
    let actalis = row_by_id(&header, &rows, "A000073");
    assert_eq!(column(&header, actalis, "Record Source"), "v5");
    assert_eq!(column(&header, actalis, "Apple EV Enabled"), "True");
    assert_eq!(column(&header, actalis, "EV As Of"), "2026-12-07");
    assert_eq!(column(&header, actalis, "Anomalies"), "");

    let diff = report.diff.unwrap();
    assert_eq!((diff.added, diff.removed), (0, 1));
    assert!(diff.changed > 0);
    let sources = fs::read_to_string(out.join("README.md")).unwrap();
    assert!(sources.contains("| API | Not downloaded in this build |"));
    assert!(sources.contains(
        "| EV values | Copied from the previous release. Newest `EV As Of` date: 2026-12-07 |"
    ));
    assert!(sources.contains("| Changes | 0 added, 1 removed, "));
}

#[test]
fn api_day_keeps_ev_as_of_while_values_are_unchanged() {
    let published = tempfile::tempdir().unwrap();
    build(&fixture_raw(), published.path(), None).unwrap();
    let csv_path = published.path().join("ccadb-distill.csv");
    let (header, mut rows) = read_csv(&csv_path);
    let index = |name: &str| header.iter().position(|h| h == name).unwrap();
    for row in &mut rows {
        if !row[index("EV As Of")].is_empty() {
            row[index("EV As Of")] = "2026-11-30".into();
        }
        if row[index("Salesforce Record ID")] == "A000073" {
            row[index("Apple EV Enabled")] = "False".into();
        }
    }
    let mut writer = csv::Writer::from_path(&csv_path).unwrap();
    writer.write_record(&header).unwrap();
    for row in &rows {
        writer.write_record(row).unwrap();
    }
    writer.flush().unwrap();

    let out = tempfile::tempdir().unwrap();
    let report = build(&fixture_raw(), out.path(), Some(published.path())).unwrap();
    let (header, rows) = read_csv(&out.path().join("ccadb-distill.csv"));

    let actalis = row_by_id(&header, &rows, "A000073");
    assert_eq!(column(&header, actalis, "Apple EV Enabled"), "True");
    assert_eq!(column(&header, actalis, "EV As Of"), "2026-12-07");
    let intermediate = row_by_id(&header, &rows, "A003869");
    assert_eq!(column(&header, intermediate, "EV As Of"), "2026-11-30");
    assert_eq!(report.diff.unwrap().changed, 1);
    let sources = fs::read_to_string(out.path().join("README.md")).unwrap();
    assert!(
        sources
            .contains("| EV values | Downloaded 2026-12-07. Newest `EV As Of` date: 2026-12-07 |")
    );
}

#[test]
fn failed_api_falls_back_to_v5() {
    let (dir, raw) = fixture_copy();
    set_summary(
        &raw,
        serde_json::json!({"outcome": "failed", "error": "HTTP 503"}),
        "auto",
    );
    let out = dir.path().join("out");
    let report = build(&raw, &out, None).unwrap();
    assert_eq!(
        report.records_source,
        ccadb_distill::model::RecordSource::V5
    );
    let sources = fs::read_to_string(out.join("README.md")).unwrap();
    assert!(sources.contains("| API | Failed (HTTP 503) |"));
    let notes = fs::read_to_string(out.join("RELEASE_NOTES.md")).unwrap();
    assert!(notes.contains("| API | Failed (HTTP 503) |"));
    assert!(notes.ends_with("See README.md. This is not a trust store.\n"));
    assert!(!notes.contains("](../../"));
}

#[test]
fn inclusion_requests_are_combined_across_cases() {
    let (dir, raw) = fixture_copy();
    let tuntrust = "2E44102AB58CB85419451C8E19D9ACF3662CAFBC614B6A53960A30F7D0E2EB41";
    rewrite_body(&raw, "inclusion-requests/inclusion-requests.csv", |body| {
        body.replace(ROOT_WITH_THREE_CASES, tuntrust)
    });
    let out = dir.path().join("out");
    build(&raw, &out, None).unwrap();
    let (header, rows) = read_csv(&out.join("ccadb-distill.csv"));
    let requests = |id| {
        let row = row_by_id(&header, &rows, id);
        [
            "Apple Inclusion Requested",
            "Chrome Inclusion Requested",
            "Microsoft Inclusion Requested",
            "Mozilla Inclusion Requested",
            "Inclusion Request Use Cases",
            "Inclusion Request Case Numbers",
        ]
        .map(|name| column(&header, row, name))
    };
    assert_eq!(
        requests("A006586"),
        [
            "True",
            "True",
            "False",
            "True",
            "Server Authentication (TLS) 1.3.6.1.5.5.7.3.1",
            "00002207;00002651;00002753"
        ]
    );
    assert_eq!(
        requests("A000073"),
        ["False", "False", "False", "False", "", ""]
    );
    assert_eq!(requests("A007931"), ["", "", "", "", "", ""]);
}

fn inclusion_error(rewrite: impl Fn(String) -> String) -> String {
    let (dir, raw) = fixture_copy();
    rewrite_body(&raw, "inclusion-requests/inclusion-requests.csv", rewrite);
    let error = build(&raw, &dir.path().join("out"), None).unwrap_err();
    format!("{error:#}")
}

#[test]
fn unusable_inclusion_reports_fail_the_build() {
    let header_only = inclusion_error(|body| body.lines().take(1).collect());
    assert!(
        header_only.contains("the report has no rows"),
        "{header_only}"
    );
    let unknown_flag = inclusion_error(|body| body.replacen("\"true\"", "\"maybe\"", 1));
    assert!(
        unknown_flag.contains("expected true or false"),
        "{unknown_flag}"
    );
}

#[test]
fn changed_header_fails_the_schema_gate() {
    let (dir, raw) = fixture_copy();
    rewrite_body(&raw, "trust-bits/trust-bits.csv", |body| {
        body.replacen("Microsoft EKUs", "Microsoft EKU List", 1)
    });
    let error = build(&raw, &dir.path().join("out"), None).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("schema changed"), "{message}");
    assert!(message.contains("Microsoft EKU List"), "{message}");
}

#[test]
fn changed_api_shape_fails_the_build() {
    let (dir, raw) = fixture_copy();
    rewrite_body(&raw, "api/2010s-page-002.json", |body| {
        body.replacen("\"EVSSLCapable\"", "\"EVSSLCapable2\"", 1)
    });
    let error = build(&raw, &dir.path().join("out"), None).unwrap_err();
    assert!(
        format!("{error:#}").contains("record shape changed"),
        "{error:#}"
    );
}

#[test]
fn known_extra_document_types_are_ignored_and_new_ones_fail_the_build() {
    for (document_type, builds) in [
        ("TSPS", true),
        ("PKI Disclosure Statement", true),
        ("Other", true),
        ("Brand New Type", false),
    ] {
        let (dir, raw) = fixture_copy();
        rewrite_body(&raw, "api/2010s-page-002.json", |body| {
            body.replacen(
                "\"DocumentType\": \"CP/CPS\"",
                &format!("\"DocumentType\": \"{document_type}\""),
                1,
            )
        });
        let result = build(&raw, &dir.path().join("out"), None);
        match result {
            Ok(_) => assert!(builds, "{document_type} should fail the build"),
            Err(error) => {
                assert!(!builds, "{document_type}: {error:#}");
                assert!(
                    format!("{error:#}").contains("unknown document type"),
                    "{error:#}"
                );
            }
        }
    }
}

#[test]
fn pem_that_does_not_match_its_fingerprint_fails_the_build() {
    let (dir, raw) = fixture_copy();
    rewrite_body(&raw, "pem/2015.csv", |body| {
        let marker = "-----BEGIN CERTIFICATE-----\n";
        let start = body.find(marker).unwrap() + marker.len() + 70;
        let mut bytes = body.into_bytes();
        bytes[start] = if bytes[start] == b'A' { b'B' } else { b'A' };
        String::from_utf8(bytes).unwrap()
    });
    let error = build(&raw, &dir.path().join("out"), None).unwrap_err();
    assert!(
        format!("{error:#}").contains("but is listed as"),
        "{error:#}"
    );
}

#[test]
fn tampered_raw_download_is_rejected() {
    let (dir, raw) = fixture_copy();
    fs::write(raw.join("v5/v5.csv"), "tampered").unwrap();
    let error = build(&raw, &dir.path().join("out"), None).unwrap_err();
    assert!(
        format!("{error:#}").contains("does not match the SHA-256"),
        "{error:#}"
    );
}
