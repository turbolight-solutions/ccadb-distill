use std::collections::{BTreeMap, BTreeSet};

use crate::cache::RawSet;
use crate::cert;
use crate::model::Fingerprint;
use crate::schema::PEM_HEADER;

use super::{
    FetchContext, PEM, Request, Source, SourceError, SourceId, csv_request, parse_fingerprint,
    read_csv, require,
};

pub struct PemSource {
    years: BTreeSet<i32>,
}

#[derive(Debug, Default)]
pub struct PemSet {
    pub certificates: BTreeMap<Fingerprint, Vec<u8>>,
    pub rows: usize,
}

impl PemSource {
    pub fn new(years: BTreeSet<i32>) -> Self {
        Self { years }
    }

    fn name(year: i32) -> String {
        format!("{year}.csv")
    }
}

impl Source for PemSource {
    type Output = PemSet;

    fn id(&self) -> SourceId {
        SourceId::Pem
    }

    fn requests(&self, ctx: &FetchContext<'_>) -> Result<Vec<Request>, SourceError> {
        Ok(self
            .years
            .iter()
            .map(|year| {
                csv_request(
                    self.id(),
                    Self::name(*year),
                    format!(
                        "{}/AllCertificatePEMsCSVFormat?NotBeforeYear={year}",
                        ctx.endpoints.reports
                    ),
                )
            })
            .collect())
    }

    fn parse(&self, raw: &RawSet) -> Result<PemSet, SourceError> {
        let mut set = PemSet::default();
        for year in &self.years {
            let entry = require(raw, self.id(), &Self::name(*year))?;
            for row in read_csv(entry, &PEM_HEADER)? {
                let fingerprint = parse_fingerprint(entry, &row, &PEM_HEADER)?;
                let der = cert::decode_verified(row.field(&PEM_HEADER, PEM), fingerprint).map_err(
                    |error| SourceError::Pem {
                        source_id: self.id().as_str(),
                        name: entry.name.clone(),
                        fingerprint,
                        error: Box::new(error),
                    },
                )?;
                set.certificates.insert(fingerprint, der);
                set.rows = set.rows.saturating_add(1);
            }
        }
        Ok(set)
    }
}
