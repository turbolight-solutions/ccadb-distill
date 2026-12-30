use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use time::OffsetDateTime;

use crate::build::record_years;
use crate::cache::{ApiOutcome, FetchSummary, RawSet, write_entry};
use crate::http::{HttpClient, HttpConfig};
use crate::model::V5Record;
use crate::options::{ApiMode, RecordsMode};
use crate::sources::api::ApiSource;
use crate::sources::inclusion::InclusionSource;
use crate::sources::pem::PemSource;
use crate::sources::root_store::RootStoreSource;
use crate::sources::trust_bits::TrustBitsSource;
use crate::sources::v5::V5Source;
use crate::sources::{Endpoints, FetchContext, Source};

#[derive(Clone, Debug)]
pub struct FetchOptions {
    pub raw_dir: PathBuf,
    pub api: ApiMode,
    pub records: RecordsMode,
    pub clean: bool,
    pub endpoints: Endpoints,
    pub http: HttpConfig,
}

struct Fetcher<'a> {
    client: HttpClient,
    raw: RawSet,
    dir: &'a Path,
    endpoints: &'a Endpoints,
    started_at: OffsetDateTime,
}

impl Fetcher<'_> {
    async fn fetch<S: Source>(&mut self, source: &S) -> anyhow::Result<S::Output> {
        loop {
            let ctx = FetchContext {
                endpoints: self.endpoints,
                raw: &self.raw,
                today: self.started_at.date(),
            };
            let pending: Vec<_> = source
                .requests(&ctx)?
                .into_iter()
                .filter(|request| !self.raw.contains(request.source, &request.name))
                .collect();
            if pending.is_empty() {
                break;
            }
            for request in pending {
                let entry = self.client.fetch(&request).await?;
                write_entry(self.dir, &entry)?;
                self.raw.insert(entry);
            }
        }
        Ok(source.parse(&self.raw)?)
    }
}

fn prepare_dir(dir: &Path, clean: bool) -> anyhow::Result<()> {
    let has_contents = dir.is_dir()
        && fs::read_dir(dir)
            .with_context(|| format!("reading {}", dir.display()))?
            .next()
            .is_some();
    if has_contents {
        if !clean {
            bail!(
                "{} is not empty; pass --clean to replace its contents with a fresh download",
                dir.display()
            );
        }
        fs::remove_dir_all(dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))
}

pub async fn fetch(options: &FetchOptions) -> anyhow::Result<FetchSummary> {
    let started_at = OffsetDateTime::now_utc();
    let api_runs = options.api.runs_on(started_at.date());
    if options.records == RecordsMode::Api && !api_runs {
        bail!("--records api needs the API to run today; check --api");
    }
    prepare_dir(&options.raw_dir, options.clean)?;

    let mut fetcher = Fetcher {
        client: HttpClient::new(options.http.clone())?,
        raw: RawSet::default(),
        dir: &options.raw_dir,
        endpoints: &options.endpoints,
        started_at,
    };
    let mut summary = FetchSummary {
        started_at,
        api_mode: options.api,
        records: options.records,
        api: ApiOutcome::NotScheduled,
        v5_error: None,
    };

    let mut records: Vec<V5Record> = Vec::new();
    if api_runs {
        match fetcher
            .fetch(&ApiSource::through_year(started_at.year()))
            .await
        {
            Ok(api) => {
                summary.api = ApiOutcome::Succeeded;
                records.extend(api.records.into_iter().map(|r| r.record));
            }
            Err(error) if options.records != RecordsMode::Api => {
                tracing::warn!(
                    error = format!("{error:#}"),
                    "API fetch failed; falling back to V5"
                );
                summary.api = ApiOutcome::Failed {
                    error: format!("{error:#}"),
                };
            }
            Err(error) => return Err(error.context("API records (--records api)")),
        }
    }

    match fetcher.fetch(&V5Source).await {
        Ok(v5) => records.extend(v5),
        Err(error)
            if summary.api == ApiOutcome::Succeeded && options.records != RecordsMode::V5 =>
        {
            tracing::warn!(
                error = format!("{error:#}"),
                "V5 fetch failed; using API records alone"
            );
            summary.v5_error = Some(format!("{error:#}"));
        }
        Err(error) => return Err(error.context("V5 records")),
    }

    fetcher
        .fetch(&PemSource::new(record_years(&records)))
        .await
        .context("PEM year reports")?;
    fetcher
        .fetch(&TrustBitsSource)
        .await
        .context("trust-bit report")?;
    for source in RootStoreSource::all() {
        fetcher
            .fetch(&source)
            .await
            .with_context(|| format!("root store report {}", source.report.name()))?;
    }
    fetcher
        .fetch(&InclusionSource)
        .await
        .context("inclusion request report")?;

    summary.save(&options.raw_dir)?;
    Ok(summary)
}
