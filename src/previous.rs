use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Context;

use crate::columns::Column;
use crate::model::V5Column;

pub const CSV_FILE: &str = "ccadb-distill.csv";

#[derive(Clone, Debug, Default)]
pub struct Published {
    pub header: Vec<String>,
    pub rows: BTreeMap<String, BTreeMap<String, String>>,
    pub row_count: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CarriedEv {
    pub values: BTreeMap<Column, String>,
    pub as_of: String,
}

impl Published {
    pub fn load(dir: &Path) -> anyhow::Result<Option<Self>> {
        let path = dir.join(CSV_FILE);
        if !path.is_file() {
            return Ok(None);
        }
        let mut reader =
            csv::Reader::from_path(&path).with_context(|| format!("reading {}", path.display()))?;
        let header: Vec<String> = reader.headers()?.iter().map(str::to_owned).collect();
        let id_column = V5Column::SalesforceRecordId.header();
        let mut published = Self {
            header: header.clone(),
            ..Self::default()
        };
        for record in reader.records() {
            let record = record.with_context(|| format!("reading {}", path.display()))?;
            let row: BTreeMap<String, String> = header
                .iter()
                .cloned()
                .zip(record.iter().map(str::to_owned))
                .collect();
            published.row_count = published.row_count.saturating_add(1);
            let id = row.get(id_column).cloned().unwrap_or_default();
            published.rows.entry(id).or_insert(row);
        }
        Ok(Some(published))
    }

    pub fn carried_ev(&self) -> BTreeMap<String, CarriedEv> {
        self.rows
            .iter()
            .filter_map(|(id, row)| {
                let as_of = row
                    .get(Column::EvAsOf.header())
                    .filter(|as_of| !as_of.is_empty())?;
                let values = Column::EV
                    .iter()
                    .filter_map(|column| {
                        row.get(column.header())
                            .filter(|value| !value.is_empty())
                            .map(|value| (*column, value.clone()))
                    })
                    .collect();
                Some((
                    id.clone(),
                    CarriedEv {
                        values,
                        as_of: as_of.clone(),
                    },
                ))
            })
            .collect()
    }
}
