use std::collections::BTreeMap;

use crate::cache::RawSet;
use crate::format::normalise_list;
use crate::model::{Fingerprint, Program};
use crate::schema::TRUST_BITS_HEADER;

use super::{
    FetchContext, Request, Source, SourceError, SourceId, csv_request, parse_fingerprint, read_csv,
    require,
};

const NAME: &str = "trust-bits.csv";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustBitsRow {
    pub statuses: BTreeMap<Program, String>,
    pub apple_trust_bits: String,
    pub microsoft_ekus: String,
    pub mozilla_trust_bits: String,
}

pub struct TrustBitsSource;

impl Source for TrustBitsSource {
    type Output = BTreeMap<Fingerprint, TrustBitsRow>;

    fn id(&self) -> SourceId {
        SourceId::TrustBits
    }

    fn requests(&self, ctx: &FetchContext<'_>) -> Result<Vec<Request>, SourceError> {
        Ok(vec![csv_request(
            self.id(),
            NAME,
            format!("{}/AllIncludedRootCertsCSV", ctx.endpoints.reports),
        )])
    }

    fn parse(&self, raw: &RawSet) -> Result<Self::Output, SourceError> {
        let entry = require(raw, self.id(), NAME)?;
        let mut rows = BTreeMap::new();
        for row in read_csv(entry, &TRUST_BITS_HEADER)? {
            let fingerprint = parse_fingerprint(entry, &row, &TRUST_BITS_HEADER)?;
            let field = |name| row.field(&TRUST_BITS_HEADER, name);
            let parsed = TrustBitsRow {
                statuses: BTreeMap::from([
                    (Program::Apple, field("Apple Status").trim().to_owned()),
                    (
                        Program::Chrome,
                        field("Google Chrome Status").trim().to_owned(),
                    ),
                    (
                        Program::Microsoft,
                        field("Microsoft Status").trim().to_owned(),
                    ),
                    (Program::Mozilla, field("Mozilla Status").trim().to_owned()),
                ]),
                apple_trust_bits: normalise_list(field("Apple Trust Bits")),
                microsoft_ekus: normalise_list(field("Microsoft EKUs")),
                mozilla_trust_bits: normalise_list(field("Mozilla Trust Bits")),
            };
            if rows.contains_key(&fingerprint) {
                tracing::warn!(%fingerprint, line = row.line, "trust-bit report repeats a root; keeping the first row");
                continue;
            }
            rows.insert(fingerprint, parsed);
        }
        Ok(rows)
    }
}
