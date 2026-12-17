use std::fs;
use std::path::Path;

use crate::cert;

pub fn certificate(fingerprint_prefix: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/raw/pem");
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "csv") {
            continue;
        }
        let mut reader = csv::Reader::from_path(&path).unwrap();
        for row in reader.records() {
            let row = row.unwrap();
            if row.get(0).unwrap().starts_with(fingerprint_prefix) {
                return cert::decode(row.get(1).unwrap()).unwrap();
            }
        }
    }
    panic!("no fixture certificate with fingerprint {fingerprint_prefix}…");
}
