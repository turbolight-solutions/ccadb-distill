use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;
use time::{Date, OffsetDateTime};

use crate::cache::{RawEntry, RawSet};
use crate::columns::Column;
use crate::format;
use crate::model::V5Record;
use crate::schema::{V5_COLUMN_COUNT, V5_HEADER};

use super::{Expect, FetchContext, Method, Request, Source, SourceError, SourceId};

const FIRST_DECADE: i32 = 1990;
const MAX_PAGES_PER_DECADE: u32 = 1000;

const FIELD_SETS: [&str; 9] = [
    "AdditionalCertificateData",
    "TrustInformation",
    "PertainingToCertificatesIssued",
    "AuditorInformation",
    "AuditInformation",
    "PolicyAndDocumentation",
    "NonAuditDocumentInformation",
    "TestWebsites",
    "Capabilities",
];

const DOCUMENTS: &str = "/NonAuditDocumentInformation";
const DOCUMENT_FIELDS: [&str; 3] = ["DocumentLink", "DocumentType", "DocumentEffectiveDate"];

#[derive(Clone, Copy, Debug)]
enum Kind {
    Text,
    Date,
    LowercaseBool,
    TitleCaseBool,
    DocumentUrls(&'static str),
    DocumentDate(&'static str),
}

const AUDITS: [(&str, &str); 7] = [
    ("Standard", "Standard"),
    ("NetSec", "NetSec"),
    ("TLS BR", "TLSBR"),
    ("TLS EVG", "TLSEVG"),
    ("Code Signing", "CodeSigning"),
    ("S/MIME BR", "SMIME"),
    ("VMC", "VMC"),
];

const AUDIT_FIELDS: [(&str, &str, Kind); 5] = [
    ("URL", "", Kind::Text),
    ("Type", "Type", Kind::Text),
    ("Statement Date", "StatementDate", Kind::Date),
    ("Period Start Date", "PeriodStartDate", Kind::Date),
    ("Period End Date", "PeriodEndDate", Kind::Date),
];

#[rustfmt::skip]
const FIELDS: [(&str, &str, Kind); 54] = [
    ("CA Owner", "/CertificateInformation/CAOwner", Kind::Text),
    ("Salesforce Record ID", "/CertificateInformation/CCADBUniqueID", Kind::Text),
    ("Certificate Name", "/CertificateInformation/CertificateName", Kind::Text),
    ("Parent Salesforce Record ID", "/CertificateInformation/ParentCCADBUniqueID", Kind::Text),
    ("Parent Certificate Name", "/CertificateInformation/ParentCertificateName", Kind::Text),
    ("Certificate Record Type", "/CertificateInformation/CertificateRecordType", Kind::Text),
    ("Subordinate CA Owner", "/CertificateInformation/SubordinateCAOwner", Kind::Text),
    ("Country", "/CertificateInformation/Country", Kind::Text),
    ("Apple Status", "/RootStoreStatus/AppleStatus", Kind::Text),
    ("Chrome Status", "/RootStoreStatus/ChromeStatus", Kind::Text),
    ("Microsoft Status", "/RootStoreStatus/MicrosoftStatus", Kind::Text),
    ("Mozilla Status", "/RootStoreStatus/MozillaStatus", Kind::Text),
    ("Status of Root Cert", "/RootStoreStatus/StatusOfRootCert", Kind::Text),
    ("Revocation Status", "/RevocationInformation/RevocationStatus", Kind::Text),
    ("SHA-256 Fingerprint", "/CertificateData/SHA256Fingerprint", Kind::Text),
    ("Parent SHA-256 Fingerprint", "/CertificateData/ParentSHA256Fingerprint", Kind::Text),
    ("Valid From (GMT)", "/CertificateData/ValidFrom", Kind::Date),
    ("Valid To (GMT)", "/CertificateData/ValidTo", Kind::Date),
    ("Authority Key Identifier", "/CertificateData/AuthorityKeyIdentifier", Kind::Text),
    ("Subject Key Identifier", "/CertificateData/SubjectKeyIdentifier", Kind::Text),
    ("Technically Constrained", "/CertificateData/TechnicallyConstrained", Kind::LowercaseBool),
    ("Trust Bits for Root Cert", "/AdditionalCertificateData/TrustBitsForRootCert", Kind::Text),
    ("EV OIDs for Root Cert", "/AdditionalCertificateData/EVOIDsForRootCert", Kind::Text),
    ("Derived Trust Bits", "/AdditionalCertificateData/DerivedTrustBits", Kind::Text),
    ("JSON Array of All Full CRL URLs", "/PertainingToCertificatesIssued/JSONArrayOfAllFullCRLURLs", Kind::Text),
    ("JSON Array of Partitioned CRLs", "/PertainingToCertificatesIssued/JSONArrayOfPartitionedCRLs", Kind::Text),
    ("DV ACME Directory URL(s)", "/PertainingToCertificatesIssued/DVACMEDirectoryURLs", Kind::Text),
    ("OV ACME Directory URL(s)", "/PertainingToCertificatesIssued/OVACMEDirectoryURLs", Kind::Text),
    ("EV ACME Directory URL(s)", "/PertainingToCertificatesIssued/EVACMEDirectoryURLs", Kind::Text),
    ("IV ACME Directory URL(s)", "/PertainingToCertificatesIssued/IVACMEDirectoryURLs", Kind::Text),
    ("Audit Firm", "/AuditorInformation/AuditFirm", Kind::Text),
    ("Audit Firm Location", "/AuditorInformation/AuditFirmLocation", Kind::Text),
    ("Audits Same as Parent", "/AuditInformation/AuditSameAsParent", Kind::LowercaseBool),
    ("Policy Documentation", "/PolicyAndDocumentation/PolicyDocumentation", Kind::Text),
    ("CA Document Repository", "/PolicyAndDocumentation/CADocumentRepository", Kind::Text),
    ("CP Same as Parent", "/PolicyAndDocumentation/CPSameAsParent", Kind::LowercaseBool),
    ("CPS Same as Parent", "/PolicyAndDocumentation/CPSSameAsParent", Kind::LowercaseBool),
    ("CP/CPS Same as Parent", "/PolicyAndDocumentation/CPCPSSameAsParent", Kind::LowercaseBool),
    ("MD/AsciiDoc CP/CPS Same as Parent", "/PolicyAndDocumentation/MDAsciiDocCPCPSSameAsParent", Kind::LowercaseBool),
    ("Certificate Policy (CP) URL", DOCUMENTS, Kind::DocumentUrls("CP")),
    ("CP Effective Date", DOCUMENTS, Kind::DocumentDate("CP")),
    ("Certificate Practice Statement (CPS) URL", DOCUMENTS, Kind::DocumentUrls("CPS")),
    ("CPS Effective Date", DOCUMENTS, Kind::DocumentDate("CPS")),
    ("Certificate Practice & Policy Statement", DOCUMENTS, Kind::DocumentUrls("CP/CPS")),
    ("CP/CPS Effective Date", DOCUMENTS, Kind::DocumentDate("CP/CPS")),
    ("MD/AsciiDoc CP/CPS URL", DOCUMENTS, Kind::DocumentUrls("MD/AsciiDoc CP/CPS")),
    ("MD/AsciiDoc CP/CPS Effective Date", DOCUMENTS, Kind::DocumentDate("MD/AsciiDoc CP/CPS")),
    ("Test Website URL - Valid", "/TestWebsites/Valid", Kind::Text),
    ("Test Website URL - Expired", "/TestWebsites/Expired", Kind::Text),
    ("Test Website URL - Revoked", "/TestWebsites/Revoked", Kind::Text),
    ("TLS Capable", "/Capabilities/TLSCapable", Kind::TitleCaseBool),
    ("TLS EV Capable", "/Capabilities/TLSEVCapable", Kind::TitleCaseBool),
    ("Code Signing Capable", "/Capabilities/CodeSigningCapable", Kind::TitleCaseBool),
    ("S/MIME Capable", "/Capabilities/SMIMECapable", Kind::TitleCaseBool),
];

const EV_FLAGS: [(Column, &str); 3] = [
    (Column::AppleEvEnabled, "/TrustInformation/AppleEVEnabled"),
    (
        Column::ChromeEvEnabled,
        "/TrustInformation/GoogleChromeEVEnabled",
    ),
    (
        Column::MicrosoftEvEnabled,
        "/TrustInformation/MicrosoftEVSSLEnabled",
    ),
];
const MOZILLA_EV_OIDS: &str = "/TrustInformation/ExtendedValidationcppOIDs";

const IGNORED_FIELDS: [&str; 1] = ["/TrustInformation/EVSSLCapable"];

const DOCUMENT_TYPES: [&str; 4] = ["CP", "CPS", "CP/CPS", "MD/AsciiDoc CP/CPS"];
const IGNORED_DOCUMENT_TYPES: [&str; 3] = ["Other", "PKI Disclosure Statement", "TSPS"];

fn audit_fields() -> impl Iterator<Item = (String, String, Kind)> {
    AUDITS.into_iter().flat_map(|(v5_prefix, api_prefix)| {
        AUDIT_FIELDS
            .into_iter()
            .map(move |(v5_suffix, api_suffix, kind)| {
                (
                    format!("{v5_prefix} Audit {v5_suffix}"),
                    format!("/AuditInformation/{api_prefix}Audit{api_suffix}"),
                    kind,
                )
            })
    })
}

fn field_map() -> BTreeMap<String, (String, Kind)> {
    FIELDS
        .iter()
        .map(|(column, path, kind)| ((*column).to_owned(), ((*path).to_owned(), *kind)))
        .chain(audit_fields().map(|(column, path, kind)| (column, (path, kind))))
        .collect()
}

fn expected_paths(fields: &BTreeMap<String, (String, Kind)>) -> BTreeSet<String> {
    fields
        .values()
        .map(|(path, _)| path.clone())
        .chain(EV_FLAGS.iter().map(|(_, path)| (*path).to_owned()))
        .chain([MOZILLA_EV_OIDS.to_owned()])
        .chain(IGNORED_FIELDS.iter().map(|path| (*path).to_owned()))
        .collect()
}

fn leaf_paths(value: &Value, prefix: &str, paths: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                leaf_paths(child, &format!("{prefix}/{key}"), paths);
            }
        }
        _ => {
            paths.insert(prefix.to_owned());
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Pagination {
    total_records: u32,
    current_page_size: u32,
    current_page_number: u32,
    next_page_number: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Meta {
    pagination: Pagination,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PageHeader {
    status: String,
    #[serde(default)]
    message: Option<String>,
    meta: Meta,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PageData {
    data: Vec<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiRecord {
    pub record: V5Record,
    pub ev: BTreeMap<Column, String>,
}

#[derive(Clone, Debug)]
pub struct ApiRecords {
    pub records: Vec<ApiRecord>,
    pub fetched_on: Option<Date>,
}

struct DecadePages<'a> {
    fetched: Vec<(&'a RawEntry, PageHeader)>,
    next_missing: Option<u32>,
}

pub struct ApiSource {
    decades: Vec<i32>,
}

impl ApiSource {
    pub fn through_year(year: i32) -> Self {
        let last = year.saturating_sub(year.rem_euclid(10));
        Self {
            decades: (FIRST_DECADE..=last).step_by(10).collect(),
        }
    }

    pub fn decades(&self) -> &[i32] {
        &self.decades
    }

    fn name(decade: i32, page: u32) -> String {
        format!("{decade}s-page-{page:03}.json")
    }

    fn request(&self, ctx: &FetchContext<'_>, decade: i32, page: u32) -> Request {
        let body = serde_json::json!({
            "Filters": { "NotBeforeDecade": decade, "PageNumber": page },
            "FieldSets": FIELD_SETS,
        });
        Request {
            source: self.id(),
            name: Self::name(decade, page),
            url: ctx.endpoints.api.clone(),
            method: Method::Post {
                json: body.to_string(),
            },
            expect: Expect::Json,
        }
    }

    fn pages<'a>(&self, raw: &'a RawSet, decade: i32) -> Result<DecadePages<'a>, SourceError> {
        let mut pages = Vec::new();
        let mut number = 1;
        while let Some(entry) = raw.get(self.id(), &Self::name(decade, number)) {
            let page = parse_page(entry, number)?;
            let next = page.meta.pagination.next_page_number;
            pages.push((entry, page));
            if next == 0 {
                return Ok(DecadePages {
                    fetched: pages,
                    next_missing: None,
                });
            }
            if next != number.saturating_add(1) || next > MAX_PAGES_PER_DECADE {
                return Err(api_error(
                    entry,
                    format!("page {number} points to page {next}"),
                ));
            }
            number = next;
        }
        Ok(DecadePages {
            fetched: pages,
            next_missing: Some(number),
        })
    }
}

fn api_error(entry: &RawEntry, message: impl Into<String>) -> SourceError {
    SourceError::Api {
        name: entry.name.clone(),
        message: message.into(),
    }
}

fn parse_page(entry: &RawEntry, expected_number: u32) -> Result<PageHeader, SourceError> {
    let page: PageHeader = serde_json::from_slice(&entry.body)
        .map_err(|error| api_error(entry, format!("unexpected response: {error}")))?;
    if page.status != "Success" {
        let message = page.message.unwrap_or_default();
        return Err(api_error(
            entry,
            format!("status {:?}: {message}", page.status),
        ));
    }
    let number = page.meta.pagination.current_page_number;
    if number != expected_number {
        return Err(api_error(
            entry,
            format!("expected page {expected_number}, got {number}"),
        ));
    }
    Ok(page)
}

fn page_records(entry: &RawEntry, header: &PageHeader) -> Result<Vec<Value>, SourceError> {
    let page: PageData = serde_json::from_slice(&entry.body)
        .map_err(|error| api_error(entry, format!("unexpected response: {error}")))?;
    let declared = header.meta.pagination.current_page_size;
    if usize::try_from(declared).ok() != Some(page.data.len()) {
        return Err(api_error(
            entry,
            format!("page says {declared} records but has {}", page.data.len()),
        ));
    }
    Ok(page.data)
}

impl Source for ApiSource {
    type Output = ApiRecords;

    fn id(&self) -> SourceId {
        SourceId::Api
    }

    fn requests(&self, ctx: &FetchContext<'_>) -> Result<Vec<Request>, SourceError> {
        let mut requests = Vec::new();
        for decade in &self.decades {
            if let Some(next) = self.pages(ctx.raw, *decade)?.next_missing {
                requests.push(self.request(ctx, *decade, next));
            }
        }
        Ok(requests)
    }

    fn parse(&self, raw: &RawSet) -> Result<ApiRecords, SourceError> {
        let fields = field_map();
        let expected = expected_paths(&fields);
        let mut records = Vec::new();
        let mut fetched_at: Option<OffsetDateTime> = None;
        for decade in &self.decades {
            let pages = self.pages(raw, *decade)?;
            if let Some(missing) = pages.next_missing {
                return Err(SourceError::Missing {
                    source_id: self.id().as_str(),
                    name: Self::name(*decade, missing),
                });
            }
            let mut decade_records: u32 = 0;
            let mut total = None;
            for (entry, header) in pages.fetched {
                fetched_at = Some(
                    fetched_at.map_or(entry.meta.fetched_at, |at| at.min(entry.meta.fetched_at)),
                );
                total.get_or_insert(header.meta.pagination.total_records);
                for value in &page_records(entry, &header)? {
                    records.push(
                        convert(value, &fields, &expected)
                            .map_err(|message| api_error(entry, message))?,
                    );
                    decade_records = decade_records.saturating_add(1);
                }
            }
            if let Some(total) = total.filter(|total| *total != decade_records) {
                return Err(SourceError::Api {
                    name: Self::name(*decade, 1),
                    message: format!("{decade}s: expected {total} records, got {decade_records}"),
                });
            }
        }
        Ok(ApiRecords {
            records,
            fetched_on: fetched_at.map(OffsetDateTime::date),
        })
    }
}

fn convert(
    value: &Value,
    fields: &BTreeMap<String, (String, Kind)>,
    expected: &BTreeSet<String>,
) -> Result<ApiRecord, String> {
    check_shape(value, expected)?;
    let id = value
        .pointer("/CertificateInformation/CCADBUniqueID")
        .and_then(Value::as_str)
        .unwrap_or("unknown record");
    let values: Vec<String> = V5_HEADER
        .iter()
        .map(|column| {
            let (path, kind) = fields
                .get(*column)
                .ok_or_else(|| format!("no API field for V5 column {column:?}"))?;
            render(value, path, *kind).map_err(|error| format!("{id} {path}: {error}"))
        })
        .collect::<Result<_, _>>()?;
    let values: [String; V5_COLUMN_COUNT] = values
        .try_into()
        .map_err(|_| format!("{id}: wrong number of fields"))?;
    let record = V5Record::new(values);
    let ev = if record.is_root() {
        ev_columns(value).map_err(|error| format!("{id}: {error}"))?
    } else {
        BTreeMap::new()
    };
    Ok(ApiRecord { record, ev })
}

fn ev_columns(value: &Value) -> Result<BTreeMap<Column, String>, String> {
    let mut ev: BTreeMap<Column, String> = EV_FLAGS
        .iter()
        .map(|(column, path)| Ok((*column, render(value, path, Kind::TitleCaseBool)?)))
        .collect::<Result<_, String>>()?;
    let oids = text(value.pointer(MOZILLA_EV_OIDS))?;
    ev.insert(Column::MozillaEvPolicyOids, format::normalise_list(&oids));
    Ok(ev)
}

fn check_shape(value: &Value, expected: &BTreeSet<String>) -> Result<(), String> {
    let mut found = BTreeSet::new();
    leaf_paths(value, "", &mut found);
    let unexpected: Vec<_> = found.difference(expected).collect();
    let missing: Vec<_> = expected.difference(&found).collect();
    if !unexpected.is_empty() || !missing.is_empty() {
        return Err(format!(
            "record shape changed: unexpected {unexpected:?}, missing {missing:?}"
        ));
    }
    let documents = value
        .pointer(DOCUMENTS)
        .and_then(Value::as_array)
        .ok_or("NonAuditDocumentInformation is not a list")?;
    for document in documents {
        let keys: BTreeSet<&str> = document
            .as_object()
            .ok_or("a NonAuditDocumentInformation entry is not an object")?
            .keys()
            .map(String::as_str)
            .collect();
        if keys != DOCUMENT_FIELDS.into_iter().collect() {
            return Err(format!("document fields changed: {keys:?}"));
        }
        let document_type = document
            .get("DocumentType")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !DOCUMENT_TYPES.contains(&document_type)
            && !IGNORED_DOCUMENT_TYPES.contains(&document_type)
        {
            return Err(format!("unknown document type {document_type:?}"));
        }
    }
    Ok(())
}

fn render(record: &Value, path: &str, kind: Kind) -> Result<String, String> {
    match kind {
        Kind::DocumentUrls(document_type) => Ok(documents(record, document_type)
            .map(|document| text(document.get("DocumentLink")))
            .collect::<Result<Vec<_>, _>>()?
            .join("; ")),
        Kind::DocumentDate(document_type) => Ok(documents(record, document_type)
            .map(|document| text(document.get("DocumentEffectiveDate")))
            .filter(|date| date.as_deref() != Ok(""))
            .map(|date| date.and_then(|date| checked_date(&date)))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .max()
            .unwrap_or_default()),
        Kind::Text => text(record.pointer(path)),
        Kind::Date => text(record.pointer(path)).and_then(|date| checked_date(&date)),
        Kind::LowercaseBool => {
            flag(record.pointer(path)).map(|value| value.map_or("", lowercase_boolean).to_owned())
        }
        Kind::TitleCaseBool => {
            flag(record.pointer(path)).map(|value| value.map_or("", format::boolean).to_owned())
        }
    }
}

fn checked_date(value: &str) -> Result<String, String> {
    format::checked_iso_date(value).map_err(|error| error.to_string())
}

fn lowercase_boolean(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn documents<'a>(record: &'a Value, document_type: &'a str) -> impl Iterator<Item = &'a Value> {
    record
        .pointer(DOCUMENTS)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(move |document| {
            document.get("DocumentType").and_then(Value::as_str) == Some(document_type)
        })
}

fn text(value: Option<&Value>) -> Result<String, String> {
    match value {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(Value::Null) => Ok(String::new()),
        other => Err(format!("expected text, found {other:?}")),
    }
}

fn flag(value: Option<&Value>) -> Result<Option<bool>, String> {
    match value {
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(Value::Null) => Ok(None),
        other => Err(format!("expected true or false, found {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_v5_column_has_exactly_one_api_field() {
        let fields = field_map();
        assert_eq!(fields.len(), V5_COLUMN_COUNT);
        for column in V5_HEADER {
            assert!(fields.contains_key(column), "{column}");
        }
    }

    #[test]
    fn document_date_is_the_newest_non_empty_one() {
        let record = serde_json::json!({
            "NonAuditDocumentInformation": [
                {"DocumentLink": "a", "DocumentType": "CP/CPS", "DocumentEffectiveDate": null},
                {"DocumentLink": "b", "DocumentType": "CP/CPS", "DocumentEffectiveDate": "2026-06-15"},
                {"DocumentLink": "c", "DocumentType": "CP/CPS", "DocumentEffectiveDate": "2026-11-13"},
                {"DocumentLink": "d", "DocumentType": "CPS", "DocumentEffectiveDate": "2027-01-01"},
                {"DocumentLink": "e", "DocumentType": "CP", "DocumentEffectiveDate": null}
            ]
        });
        let date = |document_type| render(&record, DOCUMENTS, Kind::DocumentDate(document_type));
        assert_eq!(date("CP/CPS"), Ok("2026-11-13".to_owned()));
        assert_eq!(date("CP"), Ok(String::new()));
        assert_eq!(date("MD/AsciiDoc CP/CPS"), Ok(String::new()));
    }

    #[test]
    fn decades_run_from_1990_to_the_current_one() {
        assert_eq!(
            ApiSource::through_year(2026).decades(),
            [1990, 2000, 2010, 2020]
        );
        assert_eq!(
            ApiSource::through_year(2030).decades(),
            [1990, 2000, 2010, 2020, 2030]
        );
    }
}
