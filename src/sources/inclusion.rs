use std::collections::{BTreeMap, BTreeSet};

use crate::cache::RawSet;
use crate::format;
use crate::model::{Fingerprint, Program};
use crate::schema::INCLUSION_HEADER;

use super::{
    FetchContext, Request, Source, SourceError, SourceId, csv_request, parse_fingerprint, read_csv,
    require,
};

const NAME: &str = "inclusion-requests.csv";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InclusionRequests {
    pub programs: BTreeSet<Program>,
    pub use_cases: BTreeSet<String>,
    pub case_numbers: BTreeSet<String>,
}

pub struct InclusionSource;

fn requested_column(program: Program) -> &'static str {
    match program {
        Program::Apple => "Apple Requested?",
        Program::Chrome => "Google Chrome Requested?",
        Program::Microsoft => "Microsoft Requested?",
        Program::Mozilla => "Mozilla Requested?",
    }
}

impl Source for InclusionSource {
    type Output = BTreeMap<Fingerprint, InclusionRequests>;

    fn id(&self) -> SourceId {
        SourceId::Inclusion
    }

    fn requests(&self, ctx: &FetchContext<'_>) -> Result<Vec<Request>, SourceError> {
        Ok(vec![csv_request(
            self.id(),
            NAME,
            format!(
                "{}/RootCACertificatesInclusionReportCSV",
                ctx.endpoints.reports
            ),
        )])
    }

    fn parse(&self, raw: &RawSet) -> Result<Self::Output, SourceError> {
        let entry = require(raw, self.id(), NAME)?;
        let mut by_root: Self::Output = BTreeMap::new();
        for row in read_csv(entry, &INCLUSION_HEADER)? {
            let fingerprint = parse_fingerprint(entry, &row, &INCLUSION_HEADER)?;
            let requests = by_root.entry(fingerprint).or_default();
            for program in Program::ALL {
                let requested = row.field(&INCLUSION_HEADER, requested_column(program));
                if format::parse_boolean(requested).map_err(|error| SourceError::Value {
                    source_id: self.id().as_str(),
                    name: entry.name.clone(),
                    line: row.line,
                    error,
                })? {
                    requests.programs.insert(program);
                }
            }
            requests.use_cases.extend(
                format::list_items(row.field(&INCLUSION_HEADER, "Intended Use Case(s) Served"))
                    .map(str::to_owned),
            );
            requests.case_numbers.extend(
                format::list_items(row.field(&INCLUSION_HEADER, "CCADB Inclusion Request Case #"))
                    .map(str::to_owned),
            );
        }
        if by_root.is_empty() {
            return Err(SourceError::NoRows {
                source_id: self.id().as_str(),
                name: entry.name.clone(),
            });
        }
        Ok(by_root)
    }
}
