pub mod api;
pub mod inclusion;
pub mod pem;
pub mod root_store;
pub mod trust_bits;
pub mod v5;

use time::Date;

use crate::cache::{RawEntry, RawSet};
use crate::cert::PemError;
use crate::format::FormatError;
use crate::model::{Fingerprint, InvalidFingerprint};
use crate::schema::{HeaderMismatch, check_header};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceId {
    V5,
    Api,
    Pem,
    TrustBits,
    RootStore,
    Inclusion,
}

impl SourceId {
    pub const ALL: [SourceId; 6] = [
        Self::V5,
        Self::Api,
        Self::Pem,
        Self::TrustBits,
        Self::RootStore,
        Self::Inclusion,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::V5 => "v5",
            Self::Api => "api",
            Self::Pem => "pem",
            Self::TrustBits => "trust-bits",
            Self::RootStore => "root-store",
            Self::Inclusion => "inclusion-requests",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post { json: String },
}

impl Method {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post { .. } => "POST",
        }
    }

    pub fn body(&self) -> Option<&str> {
        match self {
            Self::Get => None,
            Self::Post { json } => Some(json),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    Csv,
    Json,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub source: SourceId,
    pub name: String,
    pub url: String,
    pub method: Method,
    pub expect: Expect,
}

#[derive(Clone, Debug)]
pub struct Endpoints {
    pub reports: String,
    pub api: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            reports: "https://ccadb.my.salesforce-sites.com/ccadb".into(),
            api: "https://ccadb.my.site.com/services/apexrest/v1/allcertificaterecords".into(),
        }
    }
}

pub struct FetchContext<'a> {
    pub endpoints: &'a Endpoints,
    pub raw: &'a RawSet,
    pub today: Date,
}

pub trait Source {
    type Output;

    fn id(&self) -> SourceId;

    fn requests(&self, ctx: &FetchContext<'_>) -> Result<Vec<Request>, SourceError>;

    fn parse(&self, raw: &RawSet) -> Result<Self::Output, SourceError>;
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("{source_id}/{name}: not in the raw downloads")]
    Missing {
        source_id: &'static str,
        name: String,
    },
    #[error("{source_id}/{name}: schema changed: {mismatch}")]
    Schema {
        source_id: &'static str,
        name: String,
        mismatch: Box<HeaderMismatch>,
    },
    #[error("{source_id}/{name}: {error}")]
    Csv {
        source_id: &'static str,
        name: String,
        error: csv::Error,
    },
    #[error("{source_id}/{name} line {line}: {error}")]
    Fingerprint {
        source_id: &'static str,
        name: String,
        line: u64,
        error: InvalidFingerprint,
    },
    #[error("{source_id}/{name}: certificate {fingerprint}: {error}")]
    Pem {
        source_id: &'static str,
        name: String,
        fingerprint: Fingerprint,
        error: Box<PemError>,
    },
    #[error("{source_id}/{name} line {line}: {error}")]
    Value {
        source_id: &'static str,
        name: String,
        line: u64,
        error: FormatError,
    },
    #[error("{source_id}/{name} line {line}: expected {expected} fields")]
    FieldCount {
        source_id: &'static str,
        name: String,
        line: u64,
        expected: usize,
    },
    #[error("{source_id}/{name}: the report has no rows")]
    NoRows {
        source_id: &'static str,
        name: String,
    },
    #[error("api/{name}: {message}")]
    Api { name: String, message: String },
}

pub(crate) fn require<'a>(
    raw: &'a RawSet,
    source: SourceId,
    name: &str,
) -> Result<&'a RawEntry, SourceError> {
    raw.get(source, name).ok_or_else(|| SourceError::Missing {
        source_id: source.as_str(),
        name: name.to_owned(),
    })
}

pub(crate) struct CsvRow {
    pub line: u64,
    pub fields: csv::StringRecord,
}

impl CsvRow {
    pub fn get(&self, index: usize) -> &str {
        self.fields.get(index).unwrap_or_default()
    }

    pub fn field(&self, header: &[&str], name: &str) -> &str {
        header
            .iter()
            .position(|column| *column == name)
            .map_or("", |index| self.get(index))
    }
}

pub(crate) fn read_csv(entry: &RawEntry, expected: &[&str]) -> Result<Vec<CsvRow>, SourceError> {
    let source_id = entry.source.as_str();
    let csv_error = |error| SourceError::Csv {
        source_id,
        name: entry.name.clone(),
        error,
    };
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(entry.body.as_slice());
    let header = reader.headers().map_err(csv_error)?.clone();
    check_header(expected, &header.iter().collect::<Vec<_>>()).map_err(|mismatch| {
        SourceError::Schema {
            source_id,
            name: entry.name.clone(),
            mismatch: Box::new(mismatch),
        }
    })?;
    reader
        .records()
        .map(|record| {
            let fields = record.map_err(csv_error)?;
            let line = fields.position().map_or(0, csv::Position::line);
            Ok(CsvRow { line, fields })
        })
        .collect()
}

pub(crate) const FINGERPRINT: &str = "SHA-256 Fingerprint";
pub(crate) const PEM: &str = "X.509 Certificate (PEM)";

pub(crate) fn parse_fingerprint(
    entry: &RawEntry,
    row: &CsvRow,
    header: &[&str],
) -> Result<Fingerprint, SourceError> {
    row.field(header, FINGERPRINT)
        .parse()
        .map_err(|error| SourceError::Fingerprint {
            source_id: entry.source.as_str(),
            name: entry.name.clone(),
            line: row.line,
            error,
        })
}

pub(crate) fn csv_request(source: SourceId, name: impl Into<String>, url: String) -> Request {
    Request {
        source,
        name: name.into(),
        url,
        method: Method::Get,
        expect: Expect::Csv,
    }
}
