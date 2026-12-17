use crate::cache::RawSet;
use crate::format;
use crate::model::V5Record;
use crate::schema::{V5_COLUMN_COUNT, V5_HEADER, is_v5_date_column};

use super::{
    FetchContext, Request, Source, SourceError, SourceId, csv_request, parse_fingerprint, read_csv,
    require,
};

const NAME: &str = "v5.csv";

pub struct V5Source;

impl Source for V5Source {
    type Output = Vec<V5Record>;

    fn id(&self) -> SourceId {
        SourceId::V5
    }

    fn requests(&self, ctx: &FetchContext<'_>) -> Result<Vec<Request>, SourceError> {
        Ok(vec![csv_request(
            self.id(),
            NAME,
            format!("{}/AllCertificateRecordsCSVFormatV5", ctx.endpoints.reports),
        )])
    }

    fn parse(&self, raw: &RawSet) -> Result<Vec<V5Record>, SourceError> {
        let entry = require(raw, self.id(), NAME)?;
        read_csv(entry, &V5_HEADER)?
            .into_iter()
            .map(|row| {
                parse_fingerprint(entry, &row, &V5_HEADER)?;
                let values: Vec<String> = V5_HEADER
                    .iter()
                    .zip(row.fields.iter())
                    .map(|(column, value)| {
                        if is_v5_date_column(column) {
                            format::v5_date_to_iso(value)
                        } else {
                            Ok(value.to_owned())
                        }
                    })
                    .collect::<Result<_, _>>()
                    .map_err(|error| SourceError::Value {
                        source_id: self.id().as_str(),
                        name: entry.name.clone(),
                        line: row.line,
                        error,
                    })?;
                let values = values.try_into().map_err(|_| SourceError::FieldCount {
                    source_id: self.id().as_str(),
                    name: entry.name.clone(),
                    line: row.line,
                    expected: V5_COLUMN_COUNT,
                })?;
                Ok(V5Record::new(values))
            })
            .collect()
    }
}
