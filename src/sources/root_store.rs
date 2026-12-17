use std::collections::BTreeMap;

use crate::cache::RawSet;
use crate::cert;
use crate::columns::Column;
use crate::format::{self, FormatError};
use crate::model::{Fingerprint, Program, RootStoreReport, UseCase};
use crate::schema::{root_store_header, root_store_program_header};

use super::{
    FetchContext, PEM, Request, Source, SourceError, SourceId, csv_request, parse_fingerprint,
    read_csv, require,
};

#[derive(Clone, Copy, Debug)]
enum ValueKind {
    Text,
    List,
    UsDate,
    UnixSeconds,
}

impl ValueKind {
    fn normalise(self, value: &str) -> Result<String, FormatError> {
        match self {
            Self::Text => Ok(format::text(value)),
            Self::List => Ok(format::normalise_list(value)),
            Self::UsDate => format::us_date_to_iso(value),
            Self::UnixSeconds => format::unix_seconds_to_iso(value),
        }
    }
}

fn restriction_columns(report: RootStoreReport) -> &'static [(Column, ValueKind)] {
    use Column::*;
    use ValueKind::*;
    match (report.program, report.use_case) {
        (Program::Apple, _) => &[(AppleAppliedConstraints, Text)],
        (Program::Chrome, _) => &[
            (ChromeSctNotAfter, UnixSeconds),
            (ChromePermittedDnsNames, Text),
        ],
        (Program::Microsoft, _) => &[
            (MicrosoftNotBeforeEkus, List),
            (MicrosoftNotBeforeDate, UsDate),
            (MicrosoftDisallowedEkus, List),
            (MicrosoftDisabledDate, UsDate),
            (MicrosoftTldRestriction, Text),
        ],
        (Program::Mozilla, UseCase::Smime) => &[
            (MozillaDistrustSmimeAfter, UsDate),
            (MozillaAppliedConstraints, Text),
        ],
        (Program::Mozilla, _) => &[
            (MozillaDistrustTlsAfter, UsDate),
            (MozillaAppliedConstraints, Text),
        ],
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootStoreRow {
    pub fingerprint: Fingerprint,
    pub restrictions: BTreeMap<Column, String>,
}

#[derive(Clone, Debug)]
pub struct RootStoreData {
    pub report: RootStoreReport,
    pub rows: Vec<RootStoreRow>,
}

pub struct RootStoreSource {
    pub report: RootStoreReport,
}

impl RootStoreSource {
    pub fn all() -> Vec<Self> {
        RootStoreReport::ALL
            .into_iter()
            .map(|report| Self { report })
            .collect()
    }

    fn name(&self) -> String {
        format!("{}.csv", self.report.name())
    }
}

impl Source for RootStoreSource {
    type Output = RootStoreData;

    fn id(&self) -> SourceId {
        SourceId::RootStore
    }

    fn requests(&self, ctx: &FetchContext<'_>) -> Result<Vec<Request>, SourceError> {
        Ok(vec![csv_request(
            self.id(),
            self.name(),
            format!(
                "{}/Report?Name={}CSV",
                ctx.endpoints.reports,
                self.report.name()
            ),
        )])
    }

    fn parse(&self, raw: &RawSet) -> Result<RootStoreData, SourceError> {
        let name = self.name();
        let entry = require(raw, self.id(), &name)?;
        let header = root_store_header(self.report);
        let restriction_sources = root_store_program_header(self.report).iter().skip(1);
        let restrictions_by_source: Vec<_> = restriction_columns(self.report)
            .iter()
            .zip(restriction_sources)
            .collect();
        let rows = read_csv(entry, &header)?
            .into_iter()
            .map(|row| {
                let fingerprint = parse_fingerprint(entry, &row, &header)?;
                cert::decode_verified(row.field(&header, PEM), fingerprint).map_err(|error| {
                    SourceError::Pem {
                        source_id: self.id().as_str(),
                        name: name.clone(),
                        fingerprint,
                        error: Box::new(error),
                    }
                })?;
                let restrictions = restrictions_by_source
                    .iter()
                    .map(|((column, kind), source_column)| {
                        kind.normalise(row.field(&header, source_column))
                            .map(|value| (*column, value))
                            .map_err(|error| SourceError::Value {
                                source_id: self.id().as_str(),
                                name: name.clone(),
                                line: row.line,
                                error,
                            })
                    })
                    .collect::<Result<_, _>>()?;
                Ok(RootStoreRow {
                    fingerprint,
                    restrictions,
                })
            })
            .collect::<Result<_, SourceError>>()?;
        Ok(RootStoreData {
            report: self.report,
            rows,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_program_column_after_status_is_mapped() {
        for report in RootStoreReport::ALL {
            assert_eq!(
                restriction_columns(report).len() + 1,
                root_store_program_header(report).len(),
                "{}",
                report.name()
            );
        }
    }
}
