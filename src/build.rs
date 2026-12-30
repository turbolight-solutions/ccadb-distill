use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, bail};

use crate::cache::{ApiOutcome, FetchSummary, RawSet};
use crate::emit::{self, BuildReport};
use crate::format;
use crate::join::{self, EvSources, FreshEv, Inputs};
use crate::model::{RecordSource, V5Record};
use crate::options::RecordsMode;
use crate::previous::{CSV_FILE, Published};
use crate::records::{self, MergedRecord};
use crate::sources::Source;
use crate::sources::api::{ApiRecords, ApiSource};
use crate::sources::inclusion::InclusionSource;
use crate::sources::pem::PemSource;
use crate::sources::root_store::RootStoreSource;
use crate::sources::trust_bits::TrustBitsSource;
use crate::sources::v5::V5Source;

pub fn record_years<'a>(records: impl IntoIterator<Item = &'a V5Record>) -> BTreeSet<i32> {
    records
        .into_iter()
        .filter_map(|record| {
            let year = record.valid_from_year();
            if year.is_none() {
                tracing::warn!(
                    record = record.record_id(),
                    "unparseable Valid From date; no PEM year to fetch"
                );
            }
            year
        })
        .collect()
}

pub fn api_source(summary: &FetchSummary) -> ApiSource {
    ApiSource::through_year(summary.started_at.year())
}

struct Records {
    merged: Vec<MergedRecord>,
    source: RecordSource,
    api: Option<ApiRecords>,
}

fn load_records(summary: &FetchSummary, raw: &RawSet) -> anyhow::Result<Records> {
    let api = match summary.api {
        ApiOutcome::Succeeded => Some(api_source(summary).parse(raw).context("API records")?),
        ApiOutcome::NotScheduled | ApiOutcome::Failed { .. } => None,
    };
    let v5 = match summary.v5_error {
        None => Some(V5Source.parse(raw).context("V5 records")?),
        Some(_) => None,
    };
    let api_records = || {
        api.as_ref().map(|api| {
            api.records
                .iter()
                .map(|r| r.record.clone())
                .collect::<Vec<_>>()
        })
    };
    let preferred = match (summary.records, &api) {
        (RecordsMode::V5, _) | (RecordsMode::Auto, None) => RecordSource::V5,
        (RecordsMode::Api, None) => {
            bail!("--records api, but the API was not fetched successfully")
        }
        (RecordsMode::Api | RecordsMode::Auto, Some(_)) => RecordSource::Api,
    };
    let (merged, source) = match (api_records(), v5) {
        (Some(api_records), Some(v5)) => (records::merge(preferred, api_records, v5)?, preferred),
        (Some(api_records), None) => (
            records::single_source(api_records, RecordSource::Api)?,
            RecordSource::Api,
        ),
        (None, Some(v5)) => (
            records::single_source(v5, RecordSource::V5)?,
            RecordSource::V5,
        ),
        (None, None) => bail!("neither the API nor V5 records are available"),
    };
    Ok(Records {
        merged,
        source,
        api,
    })
}

fn ev_sources(api: Option<&ApiRecords>, previous: Option<&Published>) -> EvSources {
    let fresh = api.and_then(|api| {
        api.fetched_on.map(|fetched_on| FreshEv {
            as_of: format::date(fetched_on),
            by_record: api
                .records
                .iter()
                .map(|r| (r.record.record_id().to_owned(), r.ev.clone()))
                .collect(),
        })
    });
    EvSources {
        fresh,
        previous: previous.map(Published::carried_ev).unwrap_or_default(),
    }
}

fn newest_ev_as_of(rows: &[join::Row]) -> Option<String> {
    rows.iter()
        .filter_map(|row| row.extra.get(&crate::columns::Column::EvAsOf))
        .max()
        .cloned()
}

pub fn build(
    raw_dir: &Path,
    out_dir: &Path,
    previous_dir: Option<&Path>,
) -> anyhow::Result<BuildReport> {
    let summary = FetchSummary::load(raw_dir)?;
    let raw = RawSet::load(raw_dir)?;
    let records = load_records(&summary, &raw)?;
    let years = record_years(records.merged.iter().map(|m| &m.record));
    let pems = PemSource::new(years)
        .parse(&raw)
        .context("PEM year reports")?;
    let trust_bits = TrustBitsSource.parse(&raw).context("trust-bit report")?;
    let root_stores = RootStoreSource::all()
        .iter()
        .map(|source| source.parse(&raw))
        .collect::<Result<Vec<_>, _>>()
        .context("root store reports")?;
    let inclusion = InclusionSource
        .parse(&raw)
        .context("inclusion request report")?;
    let previous = previous_dir.map(Published::load).transpose()?.flatten();
    let ev = ev_sources(records.api.as_ref(), previous.as_ref());

    let (rows, stats) = join::join(Inputs {
        records: records.merged,
        pems: &pems,
        trust_bits: &trust_bits,
        root_stores: &root_stores,
        inclusion: &inclusion,
        ev: &ev,
    })?;

    let report = BuildReport {
        fetched_on: format::date(summary.started_at.date()),
        records_source: records.source,
        api: summary.api.clone(),
        ev_checked_on: ev.fresh.as_ref().map(|fresh| fresh.as_of.clone()),
        ev_last_changed: newest_ev_as_of(&rows),
        stats,
        diff: previous
            .as_ref()
            .map(|previous| emit::diff(previous, &rows)),
    };
    write_outputs(out_dir, &rows, &report, &raw)?;
    Ok(report)
}

fn write_outputs(
    out_dir: &Path,
    rows: &[join::Row],
    report: &BuildReport,
    raw: &RawSet,
) -> anyhow::Result<()> {
    fs::create_dir_all(out_dir).with_context(|| format!("creating {}", out_dir.display()))?;
    let mut report_json = serde_json::to_vec_pretty(report)?;
    report_json.push(b'\n');
    let files: BTreeMap<&str, Vec<u8>> = BTreeMap::from([
        (CSV_FILE, emit::csv_bytes(rows)?),
        (emit::README_FILE, emit::readme(report, raw).into_bytes()),
        (
            emit::RELEASE_NOTES_FILE,
            emit::release_notes(report, raw).into_bytes(),
        ),
        (emit::LICENSE_FILE, emit::DATA_LICENSE.as_bytes().to_vec()),
        (emit::BUILD_REPORT_FILE, report_json),
    ]);
    for (name, bytes) in files {
        let path = out_dir.join(name);
        fs::write(&path, bytes).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}
