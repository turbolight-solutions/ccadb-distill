use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::cert;
use crate::columns::Column;
use crate::format;
use crate::issuers::{self, Linkage};
use crate::model::{Fingerprint, InvalidFingerprint, Program, RootStoreReport, V5Column, V5Record};
use crate::previous::CarriedEv;
use crate::records::{Anomaly, MergedRecord};
use crate::sources::inclusion::InclusionRequests;
use crate::sources::pem::PemSet;
use crate::sources::root_store::{RootStoreData, RootStoreRow};
use crate::sources::trust_bits::TrustBitsRow;

pub const PEM_FROM_YEAR_REPORT: &str = "ccadb-year-report";
pub const PEM_MISSING: &str = "missing";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub fingerprint: Fingerprint,
    pub record: V5Record,
    pub extra: BTreeMap<Column, String>,
    pub anomalies: BTreeSet<Anomaly>,
}

impl Row {
    pub fn anomaly_list(&self) -> String {
        let rendered: Vec<String> = self.anomalies.iter().map(ToString::to_string).collect();
        format::sorted_list(rendered.iter().map(String::as_str))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportCoverage {
    pub rows: usize,
    pub matched_roots: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinStats {
    pub rows: usize,
    pub rows_with_pem: usize,
    pub status_mismatch_rows: usize,
    pub root_store_reports: BTreeMap<String, ReportCoverage>,
    pub anomalies: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Default)]
pub struct EvSources {
    pub fresh: Option<FreshEv>,
    pub previous: BTreeMap<String, CarriedEv>,
}

#[derive(Clone, Debug, Default)]
pub struct FreshEv {
    pub as_of: String,
    pub by_record: BTreeMap<String, BTreeMap<Column, String>>,
}

impl EvSources {
    fn for_record(&self, id: &str) -> Option<CarriedEv> {
        let previous = self.previous.get(id);
        let Some((fresh, values)) = self
            .fresh
            .as_ref()
            .and_then(|fresh| fresh.by_record.get(id).map(|values| (fresh, values)))
        else {
            return previous.cloned();
        };
        let values: BTreeMap<Column, String> = values
            .iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(column, value)| (*column, value.clone()))
            .collect();
        let as_of = previous
            .filter(|previous| previous.values == values)
            .map_or_else(|| fresh.as_of.clone(), |previous| previous.as_of.clone());
        Some(CarriedEv { values, as_of })
    }
}

pub struct Inputs<'a> {
    pub records: Vec<MergedRecord>,
    pub pems: &'a PemSet,
    pub trust_bits: &'a BTreeMap<Fingerprint, TrustBitsRow>,
    pub root_stores: &'a [RootStoreData],
    pub inclusion: &'a BTreeMap<Fingerprint, InclusionRequests>,
    pub ev: &'a EvSources,
}

type Listings<'a> = BTreeMap<Fingerprint, Vec<(RootStoreReport, &'a RootStoreRow)>>;

pub fn join(inputs: Inputs<'_>) -> Result<(Vec<Row>, JoinStats), InvalidFingerprint> {
    let fingerprints: Vec<Fingerprint> = inputs
        .records
        .iter()
        .map(|merged| merged.record.fingerprint())
        .collect::<Result<_, _>>()?;
    let mut records_per_fingerprint: BTreeMap<Fingerprint, usize> = BTreeMap::new();
    for fingerprint in &fingerprints {
        let count = records_per_fingerprint.entry(*fingerprint).or_default();
        *count = count.saturating_add(1);
    }
    let listings = listings(inputs.root_stores);
    let mut stated_parents: BTreeMap<Fingerprint, BTreeSet<Fingerprint>> = BTreeMap::new();
    for (merged, fingerprint) in inputs.records.iter().zip(&fingerprints) {
        if let Some(parent) = merged.record.parent_fingerprint() {
            stated_parents
                .entry(*fingerprint)
                .or_default()
                .insert(parent);
        }
    }
    let linkages = issuers::link(
        records_per_fingerprint.keys().filter_map(|fingerprint| {
            inputs
                .pems
                .certificates
                .get(fingerprint)
                .map(|der| (*fingerprint, der.as_slice()))
        }),
        &stated_parents,
    );

    let mut rows: Vec<Row> = inputs
        .records
        .into_iter()
        .zip(fingerprints)
        .map(|(merged, fingerprint)| {
            let mut row = Row {
                fingerprint,
                record: merged.record,
                extra: BTreeMap::new(),
                anomalies: merged.anomalies,
            };
            let same = records_per_fingerprint
                .get(&fingerprint)
                .copied()
                .unwrap_or(1);
            fill_certificate(&mut row, inputs.pems, same, merged.source.as_str());
            fill_issuers(&mut row, &linkages);
            if row.record.is_root() {
                fill_trust_bits(&mut row, inputs.trust_bits);
                fill_root_stores(
                    &mut row,
                    listings
                        .get(&fingerprint)
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                );
                fill_inclusion(&mut row, inputs.inclusion);
            }
            fill_ev(&mut row, inputs.ev);
            row
        })
        .collect();
    rows.sort_by(|a, b| {
        (a.fingerprint, a.record.record_id()).cmp(&(b.fingerprint, b.record.record_id()))
    });

    let stats = stats(&rows, inputs.root_stores);
    Ok((rows, stats))
}

fn listings(root_stores: &[RootStoreData]) -> Listings<'_> {
    let mut listings: Listings<'_> = BTreeMap::new();
    for data in root_stores {
        for row in &data.rows {
            listings
                .entry(row.fingerprint)
                .or_default()
                .push((data.report, row));
        }
    }
    for reports in listings.values_mut() {
        reports.sort_by_key(|(report, _)| {
            RootStoreReport::ALL
                .iter()
                .position(|known| known == report)
        });
    }
    listings
}

fn fill_certificate(
    row: &mut Row,
    pems: &PemSet,
    records_with_same_fingerprint: usize,
    record_source: &str,
) {
    match pems.certificates.get(&row.fingerprint) {
        Some(der) => {
            row.extra.insert(Column::Pem, cert::encode(der));
            row.extra
                .insert(Column::PemSource, PEM_FROM_YEAR_REPORT.to_owned());
        }
        None => {
            row.extra.insert(Column::PemSource, PEM_MISSING.to_owned());
            row.anomalies.insert(Anomaly::MissingPem);
        }
    }
    row.extra.insert(
        Column::RecordsWithSameFingerprint,
        records_with_same_fingerprint.to_string(),
    );
    if records_with_same_fingerprint > 1 {
        row.anomalies.insert(Anomaly::DuplicateFingerprint);
    }
    row.extra
        .insert(Column::RecordSource, record_source.to_owned());
}

fn fill_issuers(row: &mut Row, linkages: &BTreeMap<Fingerprint, Linkage>) {
    let issuers = match linkages.get(&row.fingerprint) {
        None => return,
        Some(Linkage::Unparseable) => {
            row.anomalies.insert(Anomaly::UnparseableCertificate);
            return;
        }
        Some(Linkage::Parsed(issuers)) => issuers,
    };
    let verified: Vec<String> = issuers.verified.iter().map(ToString::to_string).collect();
    row.extra.insert(
        Column::VerifiedIssuers,
        format::sorted_list(verified.iter().map(String::as_str)),
    );
    if !issuers.unverifiable.is_empty() {
        row.anomalies.insert(Anomaly::UnverifiableSignature);
    } else if !issuers.self_signed && issuers.verified.is_empty() {
        row.anomalies.insert(Anomaly::IssuerNotFound);
    }
    if issuers.nonstandard_encoding {
        row.anomalies.insert(Anomaly::NonstandardSignatureEncoding);
    }

    let Some(parent) = row.record.parent_fingerprint() else {
        return;
    };
    if issuers.key_matches_but_name_differs.contains(&parent) {
        row.anomalies.insert(Anomaly::IssuerNameMismatch);
    }
    let parent_is_checkable = matches!(linkages.get(&parent), Some(Linkage::Parsed(_)));
    let parent_is_verified =
        issuers.verified.contains(&parent) || (parent == row.fingerprint && issuers.self_signed);
    if parent_is_checkable && !parent_is_verified && !issuers.unverifiable.contains(&parent) {
        row.anomalies.insert(Anomaly::ParentNotVerified);
    }
}

fn status_column(program: Program) -> V5Column {
    match program {
        Program::Apple => V5Column::AppleStatus,
        Program::Chrome => V5Column::ChromeStatus,
        Program::Microsoft => V5Column::MicrosoftStatus,
        Program::Mozilla => V5Column::MozillaStatus,
    }
}

fn fill_trust_bits(row: &mut Row, trust_bits: &BTreeMap<Fingerprint, TrustBitsRow>) {
    let Some(listed) = trust_bits.get(&row.fingerprint) else {
        return;
    };
    row.extra
        .insert(Column::AppleTrustBits, listed.apple_trust_bits.clone());
    row.extra
        .insert(Column::MicrosoftEkus, listed.microsoft_ekus.clone());
    row.extra
        .insert(Column::MozillaTrustBits, listed.mozilla_trust_bits.clone());
    let disagrees = listed
        .statuses
        .iter()
        .any(|(program, status)| row.record.get(status_column(*program)).trim() != status);
    if disagrees {
        row.anomalies.insert(Anomaly::StatusMismatch);
    }
}

fn fill_root_stores(row: &mut Row, reports: &[(RootStoreReport, &RootStoreRow)]) {
    for program in Program::ALL {
        let in_program: Vec<&(RootStoreReport, &RootStoreRow)> = reports
            .iter()
            .filter(|(report, _)| report.program == program)
            .collect();
        let use_cases: Vec<&str> = in_program
            .iter()
            .map(|(report, _)| report.use_case.label())
            .collect();
        row.extra.insert(
            Column::use_cases(program),
            use_cases.join(format::LIST_SEPARATOR),
        );

        let mut values: BTreeMap<Column, Vec<&str>> = BTreeMap::new();
        for (_, listing) in &in_program {
            for (column, value) in &listing.restrictions {
                values.entry(*column).or_default().push(value);
            }
        }
        for (column, candidates) in values {
            let distinct: BTreeSet<&&str> = candidates.iter().collect();
            if distinct.len() > 1 {
                row.anomalies.insert(Anomaly::RestrictionMismatch);
            }
            if let Some(chosen) = candidates.first() {
                row.extra.insert(column, (*chosen).to_owned());
            }
        }
    }
}

fn fill_inclusion(row: &mut Row, inclusion: &BTreeMap<Fingerprint, InclusionRequests>) {
    let requests = inclusion.get(&row.fingerprint);
    for program in Program::ALL {
        let requested = requests.is_some_and(|requests| requests.programs.contains(&program));
        row.extra.insert(
            Column::inclusion_requested(program),
            format::boolean(requested).to_owned(),
        );
    }
    if let Some(requests) = requests {
        row.extra.insert(
            Column::InclusionRequestUseCases,
            format::sorted_list(requests.use_cases.iter().map(String::as_str)),
        );
        row.extra.insert(
            Column::InclusionRequestCaseNumbers,
            format::sorted_list(requests.case_numbers.iter().map(String::as_str)),
        );
    }
}

fn fill_ev(row: &mut Row, ev: &EvSources) {
    let Some(carried) = ev.for_record(row.record.record_id()) else {
        return;
    };
    if row.record.is_root() {
        for column in Column::EV {
            if let Some(value) = carried.values.get(&column) {
                row.extra.insert(column, value.clone());
            }
        }
    }
    row.extra.insert(Column::EvAsOf, carried.as_of);
}

fn stats(rows: &[Row], root_stores: &[RootStoreData]) -> JoinStats {
    let root_fingerprints: BTreeSet<Fingerprint> = rows
        .iter()
        .filter(|row| row.record.is_root())
        .map(|row| row.fingerprint)
        .collect();
    let mut stats = JoinStats {
        rows: rows.len(),
        rows_with_pem: rows
            .iter()
            .filter(|row| row.extra.contains_key(&Column::Pem))
            .count(),
        status_mismatch_rows: rows
            .iter()
            .filter(|row| row.anomalies.contains(&Anomaly::StatusMismatch))
            .count(),
        ..JoinStats::default()
    };
    for data in root_stores {
        let listed: BTreeSet<Fingerprint> = data.rows.iter().map(|row| row.fingerprint).collect();
        stats.root_store_reports.insert(
            data.report.name(),
            ReportCoverage {
                rows: data.rows.len(),
                matched_roots: listed.intersection(&root_fingerprints).count(),
            },
        );
    }
    for anomaly in rows.iter().flat_map(|row| &row.anomalies) {
        let count = stats.anomalies.entry(anomaly.to_string()).or_default();
        *count = count.saturating_add(1);
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;

    use crate::model::{RecordSource, UseCase};
    use crate::records::single_source;
    use crate::test_fixtures;

    static ROOT_DER: LazyLock<Vec<u8>> = LazyLock::new(|| test_fixtures::certificate("C0A6F4DC"));
    const INTERMEDIATE_DER: &[u8] = b"intermediate certificate";

    fn record(id: &str, der: &[u8], root: bool) -> V5Record {
        V5Record::new(record_values(id, der, root))
    }

    fn child_record(id: &str, der: &[u8], parent: &[u8]) -> V5Record {
        let mut values = record_values(id, der, false);
        values[V5Column::ParentSha256Fingerprint as usize] =
            Fingerprint::of_der(parent).to_string();
        V5Record::new(values)
    }

    fn record_values(id: &str, der: &[u8], root: bool) -> [String; 89] {
        let mut values: [String; 89] = std::array::from_fn(|_| String::new());
        values[V5Column::SalesforceRecordId as usize] = id.to_owned();
        values[V5Column::Sha256Fingerprint as usize] = Fingerprint::of_der(der).to_string();
        values[V5Column::CertificateRecordType as usize] = if root {
            "Root Certificate"
        } else {
            "Intermediate Certificate"
        }
        .to_owned();
        for column in [
            V5Column::AppleStatus,
            V5Column::ChromeStatus,
            V5Column::MicrosoftStatus,
            V5Column::MozillaStatus,
        ] {
            values[column as usize] = "Included".to_owned();
        }
        values
    }

    fn listing(
        report: RootStoreReport,
        der: &[u8],
        restrictions: &[(Column, &str)],
    ) -> RootStoreData {
        RootStoreData {
            report,
            rows: vec![RootStoreRow {
                fingerprint: Fingerprint::of_der(der),
                restrictions: restrictions
                    .iter()
                    .map(|(c, v)| (*c, (*v).to_owned()))
                    .collect(),
            }],
        }
    }

    fn report(program: Program, use_case: UseCase) -> RootStoreReport {
        RootStoreReport { program, use_case }
    }

    fn run(
        records: Vec<V5Record>,
        root_stores: &[RootStoreData],
        trust_bits: BTreeMap<Fingerprint, TrustBitsRow>,
    ) -> (Vec<Row>, JoinStats) {
        let mut pems = PemSet::default();
        pems.certificates
            .insert(Fingerprint::of_der(&ROOT_DER), ROOT_DER.to_vec());
        let ev = EvSources::default();
        join(Inputs {
            records: single_source(records, RecordSource::V5).unwrap(),
            pems: &pems,
            trust_bits: &trust_bits,
            root_stores,
            inclusion: &BTreeMap::new(),
            ev: &ev,
        })
        .unwrap()
    }

    fn join_certificates(records: Vec<V5Record>, certificates: &[&[u8]]) -> Vec<Row> {
        let mut pems = PemSet::default();
        for der in certificates {
            pems.certificates
                .insert(Fingerprint::of_der(der), der.to_vec());
        }
        join(Inputs {
            records: single_source(records, RecordSource::V5).unwrap(),
            pems: &pems,
            trust_bits: &BTreeMap::new(),
            root_stores: &[],
            inclusion: &BTreeMap::new(),
            ev: &EvSources::default(),
        })
        .unwrap()
        .0
    }

    fn summary<'a>(rows: &'a [Row], id: &str) -> (&'a str, String) {
        let row = rows.iter().find(|r| r.record.record_id() == id).unwrap();
        (
            row.extra
                .get(&Column::VerifiedIssuers)
                .map(String::as_str)
                .unwrap_or_default(),
            row.anomaly_list(),
        )
    }

    #[test]
    fn verified_issuers_are_listed_and_cross_checked_with_the_stated_parent() {
        let actalis_root = test_fixtures::certificate("55926084");
        let actalis_g2 = test_fixtures::certificate("92D76D32");
        let tuntrust_qualified = test_fixtures::certificate("21C266BC");
        let rows = join_certificates(
            vec![
                record("R1", &actalis_root, true),
                child_record("I1", &actalis_g2, &actalis_root),
                child_record("I2", &actalis_g2, &ROOT_DER),
                child_record("I3", &tuntrust_qualified, &actalis_root),
                record("R2", &ROOT_DER, true),
            ],
            &[&actalis_root, &actalis_g2, &tuntrust_qualified, &ROOT_DER],
        );
        let actalis_root_fingerprint = Fingerprint::of_der(&actalis_root).to_string();
        assert_eq!(summary(&rows, "R1"), ("", String::new()));
        assert_eq!(
            summary(&rows, "I1"),
            (
                actalis_root_fingerprint.as_str(),
                "duplicate-fingerprint".to_owned()
            )
        );
        assert_eq!(
            summary(&rows, "I2"),
            (
                actalis_root_fingerprint.as_str(),
                "duplicate-fingerprint;parent-not-verified".to_owned()
            )
        );
        assert_eq!(
            summary(&rows, "I3"),
            ("", "issuer-not-found;parent-not-verified".to_owned())
        );
        assert_eq!(summary(&rows, "R2"), ("", String::new()));
    }

    #[test]
    fn stated_parent_without_a_pem_is_not_cross_checked() {
        let actalis_g2 = test_fixtures::certificate("92D76D32");
        let rows = join_certificates(
            vec![child_record("I1", &actalis_g2, b"absent parent")],
            &[&actalis_g2],
        );
        assert_eq!(summary(&rows, "I1"), ("", "issuer-not-found".to_owned()));
    }

    #[test]
    fn unparseable_certificates_are_flagged() {
        let rows = join_certificates(
            vec![record("A1", INTERMEDIATE_DER, false)],
            &[INTERMEDIATE_DER],
        );
        assert_eq!(
            summary(&rows, "A1"),
            ("", "unparseable-certificate".to_owned())
        );
    }

    #[test]
    fn missing_pem_and_duplicates_are_flagged() {
        let (rows, stats) = run(
            vec![
                record("A2", &ROOT_DER, false),
                record("A1", &ROOT_DER, true),
                record("A3", INTERMEDIATE_DER, false),
            ],
            &[],
            BTreeMap::new(),
        );
        let root = rows.iter().find(|r| r.record.record_id() == "A1").unwrap();
        assert_eq!(root.extra[&Column::RecordsWithSameFingerprint], "2");
        assert_eq!(root.anomaly_list(), "duplicate-fingerprint");
        assert_eq!(root.extra[&Column::PemSource], PEM_FROM_YEAR_REPORT);
        let orphan = rows.iter().find(|r| r.record.record_id() == "A3").unwrap();
        assert_eq!(orphan.anomaly_list(), "missing-pem");
        assert_eq!(stats.rows_with_pem, 2);
    }

    #[test]
    fn rows_are_sorted_by_fingerprint_then_record_id() {
        let (rows, _) = run(
            vec![
                record("A2", &ROOT_DER, false),
                record("A1", &ROOT_DER, true),
                record("A3", INTERMEDIATE_DER, false),
            ],
            &[],
            BTreeMap::new(),
        );
        let keys: Vec<_> = rows
            .iter()
            .map(|r| (r.fingerprint, r.record.record_id().to_owned()))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn tls_server_report_wins_restriction_conflicts() {
        let stores = [
            listing(
                report(Program::Mozilla, UseCase::Smime),
                &ROOT_DER,
                &[(Column::MozillaAppliedConstraints, "smime")],
            ),
            listing(
                report(Program::Mozilla, UseCase::TlsServerAuthentication),
                &ROOT_DER,
                &[(Column::MozillaAppliedConstraints, "tls")],
            ),
        ];
        let (rows, stats) = run(
            vec![record("A1", &ROOT_DER, true)],
            &stores,
            BTreeMap::new(),
        );
        let row = &rows[0];
        assert_eq!(row.extra[&Column::MozillaAppliedConstraints], "tls");
        assert_eq!(
            row.extra[&Column::MozillaUseCases],
            "TLS Server Authentication;S/MIME"
        );
        assert_eq!(row.anomaly_list(), "restriction-mismatch");
        assert_eq!(stats.root_store_reports["MozillaSMIME"].matched_roots, 1);
    }

    #[test]
    fn intermediates_get_no_program_columns() {
        let stores = [listing(
            report(Program::Apple, UseCase::Smime),
            INTERMEDIATE_DER,
            &[],
        )];
        let (rows, stats) = run(
            vec![record("A3", INTERMEDIATE_DER, false)],
            &stores,
            BTreeMap::new(),
        );
        assert!(!rows[0].extra.contains_key(&Column::AppleUseCases));
        assert_eq!(stats.root_store_reports["AppleSMIME"].matched_roots, 0);
    }

    #[test]
    fn trust_bit_statuses_are_cross_checked() {
        let mut listed = TrustBitsRow {
            apple_trust_bits: "serverAuth".into(),
            ..TrustBitsRow::default()
        };
        for program in Program::ALL {
            listed.statuses.insert(program, "Included".into());
        }
        listed.statuses.insert(Program::Mozilla, "Removed".into());
        let trust_bits = BTreeMap::from([(Fingerprint::of_der(&ROOT_DER), listed)]);
        let (rows, stats) = run(vec![record("A1", &ROOT_DER, true)], &[], trust_bits);
        assert_eq!(rows[0].extra[&Column::AppleTrustBits], "serverAuth");
        assert_eq!(rows[0].anomaly_list(), "status-mismatch");
        assert_eq!(stats.status_mismatch_rows, 1);
    }

    #[test]
    fn ev_prefers_fresh_values_and_falls_back_to_previous() {
        let ev = EvSources {
            fresh: Some(FreshEv {
                as_of: "2026-12-07".into(),
                by_record: BTreeMap::from([(
                    "A1".to_owned(),
                    BTreeMap::from([(Column::AppleEvEnabled, "True".to_owned())]),
                )]),
            }),
            previous: BTreeMap::from([(
                "A2".to_owned(),
                CarriedEv {
                    values: BTreeMap::from([(Column::AppleEvEnabled, "False".to_owned())]),
                    as_of: "2026-11-30".into(),
                },
            )]),
        };
        let mut a = Row {
            fingerprint: Fingerprint::of_der(&ROOT_DER),
            record: record("A1", &ROOT_DER, true),
            extra: BTreeMap::new(),
            anomalies: BTreeSet::new(),
        };
        let mut b = Row {
            record: record("A2", &ROOT_DER, true),
            ..a.clone()
        };
        fill_ev(&mut a, &ev);
        fill_ev(&mut b, &ev);
        assert_eq!(
            (
                a.extra[&Column::AppleEvEnabled].as_str(),
                a.extra[&Column::EvAsOf].as_str()
            ),
            ("True", "2026-12-07")
        );
        assert_eq!(
            (
                b.extra[&Column::AppleEvEnabled].as_str(),
                b.extra[&Column::EvAsOf].as_str()
            ),
            ("False", "2026-11-30")
        );
    }

    #[test]
    fn ev_as_of_is_kept_while_values_are_unchanged() {
        let previous = |values: &[(Column, &str)]| CarriedEv {
            values: values
                .iter()
                .map(|(column, value)| (*column, (*value).to_owned()))
                .collect(),
            as_of: "2026-11-30".into(),
        };
        let ev = EvSources {
            fresh: Some(FreshEv {
                as_of: "2026-12-07".into(),
                by_record: BTreeMap::from([
                    (
                        "A1".to_owned(),
                        BTreeMap::from([
                            (Column::AppleEvEnabled, "True".to_owned()),
                            (Column::ChromeEvEnabled, String::new()),
                        ]),
                    ),
                    (
                        "A2".to_owned(),
                        BTreeMap::from([(Column::AppleEvEnabled, "True".to_owned())]),
                    ),
                    ("A3".to_owned(), BTreeMap::new()),
                    ("A4".to_owned(), BTreeMap::new()),
                ]),
            }),
            previous: BTreeMap::from([
                (
                    "A1".to_owned(),
                    previous(&[(Column::AppleEvEnabled, "True")]),
                ),
                (
                    "A2".to_owned(),
                    previous(&[(Column::AppleEvEnabled, "False")]),
                ),
                ("A3".to_owned(), previous(&[])),
            ]),
        };
        let as_of = |id| ev.for_record(id).map(|carried| carried.as_of);
        assert_eq!(as_of("A1").as_deref(), Some("2026-11-30"));
        assert_eq!(as_of("A2").as_deref(), Some("2026-12-07"));
        assert_eq!(as_of("A3").as_deref(), Some("2026-11-30"));
        assert_eq!(as_of("A4").as_deref(), Some("2026-12-07"));
        assert_eq!(as_of("A5"), None);
    }
}
