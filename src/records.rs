use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::format;
use crate::model::{RecordSource, V5Record};
use crate::schema::V5_HEADER;

const OWNER_LEVEL_IN_V5_FOR_ROOTS: [&str; 2] = ["CA Document Repository", "Policy Documentation"];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Anomaly {
    MissingPem,
    DuplicateFingerprint,
    StatusMismatch,
    RestrictionMismatch,
    UnparseableCertificate,
    UnverifiableSignature,
    NonstandardSignatureEncoding,
    IssuerNotFound,
    IssuerNameMismatch,
    ParentNotVerified,
    OnlyInApi,
    OnlyInV5,
    ApiV5Diff(&'static str),
}

impl fmt::Display for Anomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPem => f.write_str("missing-pem"),
            Self::DuplicateFingerprint => f.write_str("duplicate-fingerprint"),
            Self::StatusMismatch => f.write_str("status-mismatch"),
            Self::RestrictionMismatch => f.write_str("restriction-mismatch"),
            Self::UnparseableCertificate => f.write_str("unparseable-certificate"),
            Self::UnverifiableSignature => f.write_str("unverifiable-signature"),
            Self::NonstandardSignatureEncoding => f.write_str("nonstandard-signature-encoding"),
            Self::IssuerNotFound => f.write_str("issuer-not-found"),
            Self::IssuerNameMismatch => f.write_str("issuer-name-mismatch"),
            Self::ParentNotVerified => f.write_str("parent-not-verified"),
            Self::OnlyInApi => f.write_str("api-v5-diff:only-in-api"),
            Self::OnlyInV5 => f.write_str("api-v5-diff:only-in-v5"),
            Self::ApiV5Diff(column) => write!(f, "api-v5-diff:{column}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedRecord {
    pub record: V5Record,
    pub source: RecordSource,
    pub anomalies: BTreeSet<Anomaly>,
}

#[derive(Debug, thiserror::Error)]
#[error("{source_name} has more than one record with Salesforce Record ID {id:?}")]
pub struct DuplicateRecordId {
    pub source_name: &'static str,
    pub id: String,
}

fn by_id(
    records: Vec<V5Record>,
    source: RecordSource,
) -> Result<BTreeMap<String, V5Record>, DuplicateRecordId> {
    let mut map = BTreeMap::new();
    for record in records {
        let id = record.record_id().to_owned();
        if map.insert(id.clone(), record).is_some() {
            return Err(DuplicateRecordId {
                source_name: source.as_str(),
                id,
            });
        }
    }
    Ok(map)
}

pub fn single_source(
    records: Vec<V5Record>,
    source: RecordSource,
) -> Result<Vec<MergedRecord>, DuplicateRecordId> {
    Ok(by_id(records, source)?
        .into_values()
        .map(|record| MergedRecord {
            record,
            source,
            anomalies: BTreeSet::new(),
        })
        .collect())
}

pub fn merge(
    preferred: RecordSource,
    api: Vec<V5Record>,
    v5: Vec<V5Record>,
) -> Result<Vec<MergedRecord>, DuplicateRecordId> {
    let mut api = by_id(api, RecordSource::Api)?;
    let mut v5 = by_id(v5, RecordSource::V5)?;
    let ids: BTreeSet<String> = api.keys().chain(v5.keys()).cloned().collect();
    Ok(ids
        .into_iter()
        .filter_map(|id| match (api.remove(&id), v5.remove(&id)) {
            (Some(api_record), Some(v5_record)) => {
                let anomalies = differing_columns(&api_record, &v5_record)
                    .map(Anomaly::ApiV5Diff)
                    .collect();
                let (record, source) = match preferred {
                    RecordSource::Api => (api_record, RecordSource::Api),
                    RecordSource::V5 => (v5_record, RecordSource::V5),
                };
                Some(MergedRecord {
                    record,
                    source,
                    anomalies,
                })
            }
            (Some(record), None) => Some(MergedRecord {
                record,
                source: RecordSource::Api,
                anomalies: BTreeSet::from([Anomaly::OnlyInApi]),
            }),
            (None, Some(record)) => Some(MergedRecord {
                record,
                source: RecordSource::V5,
                anomalies: BTreeSet::from([Anomaly::OnlyInV5]),
            }),
            (None, None) => None,
        })
        .collect())
}

fn differing_columns<'a>(
    api: &'a V5Record,
    v5: &'a V5Record,
) -> impl Iterator<Item = &'static str> + 'a {
    V5_HEADER
        .iter()
        .zip(api.values().iter().zip(v5.values()))
        .filter(|(_, (a, b))| format::text(a) != format::text(b))
        .map(|(column, _)| *column)
        .filter(|column| !(v5.is_root() && OWNER_LEVEL_IN_V5_FOR_ROOTS.contains(column)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::V5Column;

    fn record(id: &str, owner: &str) -> V5Record {
        let mut values: [String; 89] = std::array::from_fn(|_| String::new());
        values[0] = owner.to_owned();
        values[V5Column::SalesforceRecordId as usize] = id.to_owned();
        V5Record::new(values)
    }

    #[test]
    fn differences_and_one_sided_records_become_anomalies() {
        let api = vec![
            record("A1", "Owner"),
            record("A2", "New name"),
            record("A3", "Only API"),
        ];
        let v5 = vec![
            record("A1", "Owner\r\n"),
            record("A2", "Old name"),
            record("A4", "Only V5"),
        ];
        let merged = merge(RecordSource::Api, api, v5).unwrap();
        let summary: Vec<_> = merged
            .iter()
            .map(|m| {
                (
                    m.record.record_id().to_owned(),
                    m.source,
                    m.anomalies
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("A1".into(), RecordSource::Api, vec![]),
                (
                    "A2".into(),
                    RecordSource::Api,
                    vec!["api-v5-diff:CA Owner".to_owned()]
                ),
                (
                    "A3".into(),
                    RecordSource::Api,
                    vec!["api-v5-diff:only-in-api".to_owned()]
                ),
                (
                    "A4".into(),
                    RecordSource::V5,
                    vec!["api-v5-diff:only-in-v5".to_owned()]
                ),
            ]
        );
    }

    #[test]
    fn owner_level_columns_are_compared_on_intermediates_only() {
        assert!(
            OWNER_LEVEL_IN_V5_FOR_ROOTS
                .iter()
                .all(|column| V5_HEADER.contains(column))
        );
        let with = |id: &str, record_type: &str, documentation: &str| {
            let mut values: [String; 89] = std::array::from_fn(|_| String::new());
            values[V5Column::SalesforceRecordId as usize] = id.to_owned();
            values[V5Column::CertificateRecordType as usize] = record_type.to_owned();
            for column in OWNER_LEVEL_IN_V5_FOR_ROOTS {
                let index = V5_HEADER.iter().position(|h| *h == column).unwrap();
                values[index] = documentation.to_owned();
            }
            V5Record::new(values)
        };
        let merged = merge(
            RecordSource::V5,
            vec![
                with("A1", "Root Certificate", ""),
                with("A2", "Intermediate Certificate", "https://old"),
            ],
            vec![
                with("A1", "Root Certificate", "https://owner"),
                with("A2", "Intermediate Certificate", "https://new"),
            ],
        )
        .unwrap();
        let anomalies: Vec<String> = merged
            .iter()
            .flat_map(|m| m.anomalies.iter().map(ToString::to_string))
            .collect();
        assert_eq!(
            anomalies,
            [
                "api-v5-diff:CA Document Repository",
                "api-v5-diff:Policy Documentation"
            ]
        );
        assert!(merged[0].anomalies.is_empty());
    }

    #[test]
    fn preferred_source_supplies_the_values() {
        let merged = merge(
            RecordSource::V5,
            vec![record("A1", "api")],
            vec![record("A1", "v5")],
        )
        .unwrap();
        assert_eq!(merged[0].record.values()[0], "v5");
        assert_eq!(merged[0].source, RecordSource::V5);
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        assert!(
            single_source(vec![record("A1", "x"), record("A1", "y")], RecordSource::V5).is_err()
        );
    }
}
