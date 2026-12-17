use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::options::{ApiMode, RecordsMode};
use crate::sources::SourceId;

const META_SUFFIX: &str = ".meta.json";
const SUMMARY_FILE: &str = "fetch.json";

#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{path}: {source}")]
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("{path}: body does not match the SHA-256 in its metadata")]
    Corrupt { path: PathBuf },
    #[error("{0}: no fetch summary; run `fetch` first")]
    NoSummary(PathBuf),
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> CacheError + '_ {
    move |source| CacheError::Io {
        path: path.to_owned(),
        source,
    }
}

fn json_error(path: &Path) -> impl FnOnce(serde_json::Error) -> CacheError + '_ {
    move |source| CacheError::Json {
        path: path.to_owned(),
        source,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResponseMeta {
    pub url: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub fetched_at: OffsetDateTime,
    pub status: u16,
    pub content_type: Option<String>,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug)]
pub struct RawEntry {
    pub source: SourceId,
    pub name: String,
    pub meta: ResponseMeta,
    pub body: Vec<u8>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Clone, Debug, Default)]
pub struct RawSet {
    entries: BTreeMap<(SourceId, String), RawEntry>,
}

impl RawSet {
    pub fn load(dir: &Path) -> Result<Self, CacheError> {
        let mut set = Self::default();
        for source in SourceId::ALL {
            let source_dir = dir.join(source.as_str());
            if !source_dir.is_dir() {
                continue;
            }
            for item in fs::read_dir(&source_dir).map_err(io_error(&source_dir))? {
                let path = item.map_err(io_error(&source_dir))?.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned)
                else {
                    continue;
                };
                if name.ends_with(META_SUFFIX) || name.starts_with('.') {
                    continue;
                }
                set.insert(read_entry(source, &source_dir, name)?);
            }
        }
        Ok(set)
    }

    pub fn insert(&mut self, entry: RawEntry) {
        self.entries
            .insert((entry.source, entry.name.clone()), entry);
    }

    pub fn contains(&self, source: SourceId, name: &str) -> bool {
        self.entries.contains_key(&(source, name.to_owned()))
    }

    pub fn get(&self, source: SourceId, name: &str) -> Option<&RawEntry> {
        self.entries.get(&(source, name.to_owned()))
    }

    pub fn of(&self, source: SourceId) -> impl Iterator<Item = &RawEntry> {
        self.entries
            .values()
            .filter(move |entry| entry.source == source)
    }

    pub fn all(&self) -> impl Iterator<Item = &RawEntry> {
        self.entries.values()
    }
}

fn read_entry(source: SourceId, dir: &Path, name: String) -> Result<RawEntry, CacheError> {
    let body_path = dir.join(&name);
    let meta_path = dir.join(format!("{name}{META_SUFFIX}"));
    let body = fs::read(&body_path).map_err(io_error(&body_path))?;
    let meta_bytes = fs::read(&meta_path).map_err(io_error(&meta_path))?;
    let meta: ResponseMeta = serde_json::from_slice(&meta_bytes).map_err(json_error(&meta_path))?;
    if sha256_hex(&body) != meta.sha256 {
        return Err(CacheError::Corrupt { path: body_path });
    }
    Ok(RawEntry {
        source,
        name,
        meta,
        body,
    })
}

pub fn write_entry(dir: &Path, entry: &RawEntry) -> Result<(), CacheError> {
    let source_dir = dir.join(entry.source.as_str());
    fs::create_dir_all(&source_dir).map_err(io_error(&source_dir))?;
    let body_path = source_dir.join(&entry.name);
    fs::write(&body_path, &entry.body).map_err(io_error(&body_path))?;
    let meta_path = source_dir.join(format!("{}{META_SUFFIX}", entry.name));
    write_json(&meta_path, &entry.meta)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum ApiOutcome {
    NotScheduled,
    Succeeded,
    Failed { error: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FetchSummary {
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    pub api_mode: ApiMode,
    pub records: RecordsMode,
    pub api: ApiOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v5_error: Option<String>,
}

impl FetchSummary {
    pub fn load(dir: &Path) -> Result<Self, CacheError> {
        let path = dir.join(SUMMARY_FILE);
        let bytes = fs::read(&path).map_err(|_| CacheError::NoSummary(dir.to_owned()))?;
        serde_json::from_slice(&bytes).map_err(json_error(&path))
    }

    pub fn save(&self, dir: &Path) -> Result<(), CacheError> {
        fs::create_dir_all(dir).map_err(io_error(dir))?;
        write_json(&dir.join(SUMMARY_FILE), self)
    }
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<(), CacheError> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(json_error(path))?;
    bytes.push(b'\n');
    fs::write(path, bytes).map_err(io_error(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn entry(body: &[u8]) -> RawEntry {
        RawEntry {
            source: SourceId::V5,
            name: "v5.csv".into(),
            meta: ResponseMeta {
                url: "https://example.test/v5".into(),
                method: "GET".into(),
                request_body: None,
                fetched_at: datetime!(2026-12-10 06:23:00 UTC),
                status: 200,
                content_type: Some("text/csv".into()),
                size: body.len() as u64,
                sha256: sha256_hex(body),
            },
            body: body.to_vec(),
        }
    }

    #[test]
    fn entries_round_trip_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        write_entry(dir.path(), &entry(b"a,b\n")).unwrap();
        let set = RawSet::load(dir.path()).unwrap();
        let loaded = set.get(SourceId::V5, "v5.csv").unwrap();
        assert_eq!(loaded.body, b"a,b\n");
        assert_eq!(loaded.meta, entry(b"a,b\n").meta);
    }

    #[test]
    fn tampered_body_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        write_entry(dir.path(), &entry(b"a,b\n")).unwrap();
        fs::write(dir.path().join("v5").join("v5.csv"), b"a,c\n").unwrap();
        assert!(matches!(
            RawSet::load(dir.path()),
            Err(CacheError::Corrupt { .. })
        ));
    }
}
