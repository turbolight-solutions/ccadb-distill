#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

pub fn fixture_raw() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/raw")
}

pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_dir(&path, &target);
        } else {
            fs::copy(&path, &target).unwrap();
        }
    }
}

pub fn fixture_copy() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("raw");
    copy_dir(&fixture_raw(), &raw);
    (dir, raw)
}

pub fn rewrite_body(raw: &Path, relative: &str, edit: impl FnOnce(String) -> String) {
    let path = raw.join(relative);
    let body = edit(fs::read_to_string(&path).unwrap());
    fs::write(&path, &body).unwrap();
    let meta_path = raw.join(format!("{relative}.meta.json"));
    let mut meta: serde_json::Value =
        serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
    meta["size"] = body.len().into();
    meta["sha256"] = Sha256::digest(body.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .into();
    fs::write(&meta_path, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
}

pub fn set_summary(raw: &Path, api: serde_json::Value, records: &str) {
    let path = raw.join("fetch.json");
    let mut summary: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    summary["api"] = api;
    summary["records"] = records.into();
    fs::write(&path, serde_json::to_vec_pretty(&summary).unwrap()).unwrap();
}

pub fn read_csv(path: &Path) -> (Vec<String>, Vec<Vec<String>>) {
    let mut reader = csv::Reader::from_path(path).unwrap();
    let header = reader
        .headers()
        .unwrap()
        .iter()
        .map(str::to_owned)
        .collect();
    let rows = reader
        .records()
        .map(|r| r.unwrap().iter().map(str::to_owned).collect())
        .collect();
    (header, rows)
}

pub fn column<'a>(header: &[String], row: &'a [String], name: &str) -> &'a str {
    let index = header
        .iter()
        .position(|h| h == name)
        .unwrap_or_else(|| panic!("no column {name}"));
    &row[index]
}

pub fn row_by_id<'a>(header: &[String], rows: &'a [Vec<String>], id: &str) -> &'a [String] {
    rows.iter()
        .find(|row| column(header, row, "Salesforce Record ID") == id)
        .unwrap_or_else(|| panic!("no row {id}"))
}
