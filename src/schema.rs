use std::fmt;

use crate::model::{Program, RootStoreReport, UseCase};

pub const V5_COLUMN_COUNT: usize = 89;

pub const V5_HEADER: [&str; V5_COLUMN_COUNT] = [
    "CA Owner",
    "Salesforce Record ID",
    "Certificate Name",
    "Parent Salesforce Record ID",
    "Parent Certificate Name",
    "Certificate Record Type",
    "Subordinate CA Owner",
    "Apple Status",
    "Chrome Status",
    "Microsoft Status",
    "Mozilla Status",
    "Status of Root Cert",
    "Revocation Status",
    "SHA-256 Fingerprint",
    "Parent SHA-256 Fingerprint",
    "Valid From (GMT)",
    "Valid To (GMT)",
    "Authority Key Identifier",
    "Subject Key Identifier",
    "Technically Constrained",
    "Trust Bits for Root Cert",
    "EV OIDs for Root Cert",
    "Derived Trust Bits",
    "JSON Array of All Full CRL URLs",
    "JSON Array of Partitioned CRLs",
    "DV ACME Directory URL(s)",
    "OV ACME Directory URL(s)",
    "EV ACME Directory URL(s)",
    "IV ACME Directory URL(s)",
    "Audit Firm",
    "Audit Firm Location",
    "Audits Same as Parent",
    "Standard Audit URL",
    "Standard Audit Type",
    "Standard Audit Statement Date",
    "Standard Audit Period Start Date",
    "Standard Audit Period End Date",
    "NetSec Audit URL",
    "NetSec Audit Type",
    "NetSec Audit Statement Date",
    "NetSec Audit Period Start Date",
    "NetSec Audit Period End Date",
    "TLS BR Audit URL",
    "TLS BR Audit Type",
    "TLS BR Audit Statement Date",
    "TLS BR Audit Period Start Date",
    "TLS BR Audit Period End Date",
    "TLS EVG Audit URL",
    "TLS EVG Audit Type",
    "TLS EVG Audit Statement Date",
    "TLS EVG Audit Period Start Date",
    "TLS EVG Audit Period End Date",
    "Code Signing Audit URL",
    "Code Signing Audit Type",
    "Code Signing Audit Statement Date",
    "Code Signing Audit Period Start Date",
    "Code Signing Audit Period End Date",
    "S/MIME BR Audit URL",
    "S/MIME BR Audit Type",
    "S/MIME BR Audit Statement Date",
    "S/MIME BR Audit Period Start Date",
    "S/MIME BR Audit Period End Date",
    "VMC Audit URL",
    "VMC Audit Type",
    "VMC Audit Statement Date",
    "VMC Audit Period Start Date",
    "VMC Audit Period End Date",
    "Policy Documentation",
    "CA Document Repository",
    "CP Same as Parent",
    "Certificate Policy (CP) URL",
    "CP Effective Date",
    "CPS Same as Parent",
    "Certificate Practice Statement (CPS) URL",
    "CPS Effective Date",
    "CP/CPS Same as Parent",
    "Certificate Practice & Policy Statement",
    "CP/CPS Effective Date",
    "MD/AsciiDoc CP/CPS Same as Parent",
    "MD/AsciiDoc CP/CPS URL",
    "MD/AsciiDoc CP/CPS Effective Date",
    "Test Website URL - Valid",
    "Test Website URL - Expired",
    "Test Website URL - Revoked",
    "TLS Capable",
    "TLS EV Capable",
    "Code Signing Capable",
    "S/MIME Capable",
    "Country",
];

pub fn is_v5_date_column(column: &str) -> bool {
    column.ends_with(" Date") || column == "Valid From (GMT)" || column == "Valid To (GMT)"
}

pub const PEM_HEADER: [&str; 2] = ["SHA-256 Fingerprint", "X.509 Certificate (PEM)"];

pub const TRUST_BITS_HEADER: [&str; 10] = [
    "CA Owner",
    "Certificate Name",
    "Apple Status",
    "Apple Trust Bits",
    "Google Chrome Status",
    "Microsoft Status",
    "Microsoft EKUs",
    "Mozilla Status",
    "Mozilla Trust Bits",
    "SHA-256 Fingerprint",
];

pub const INCLUSION_HEADER: [&str; 10] = [
    "Subject",
    "CA Owner",
    "X.509 Certificate (PEM)",
    "SHA-256 Fingerprint",
    "Intended Use Case(s) Served",
    "CCADB Inclusion Request Case #",
    "Apple Requested?",
    "Google Chrome Requested?",
    "Microsoft Requested?",
    "Mozilla Requested?",
];

pub const ROOT_STORE_COMMON_HEADER: [&str; 9] = [
    "CA Owner",
    "Certificate Name",
    "SHA-256 Fingerprint",
    "SPKI SHA256",
    "Valid From (GMT)",
    "Valid To (GMT)",
    "Full CRL Issued By This CA",
    "JSON Array of Partitioned CRLs",
    "X.509 Certificate (PEM)",
];

pub fn root_store_program_header(report: RootStoreReport) -> &'static [&'static str] {
    match (report.program, report.use_case) {
        (Program::Apple, _) => &["Apple Status", "Apple Applied Constraints"],
        (Program::Chrome, _) => &[
            "Google Chrome Status",
            "sct_not_after_sec",
            "permitted_dns_names",
        ],
        (Program::Microsoft, _) => &[
            "Microsoft Status",
            "Microsoft Not Before EKU List",
            "Microsoft Not Before Date",
            "Microsoft Disallow EKU List",
            "Microsoft Disabled Date",
            "Microsoft TLD Restriction",
        ],
        (Program::Mozilla, UseCase::Smime) => &[
            "Mozilla Status",
            "Distrust for S/MIME After Date",
            "Mozilla Applied Constraints",
        ],
        (Program::Mozilla, _) => &[
            "Mozilla Status",
            "Distrust for TLS After Date",
            "Mozilla Applied Constraints",
        ],
    }
}

pub fn root_store_header(report: RootStoreReport) -> Vec<&'static str> {
    ROOT_STORE_COMMON_HEADER
        .iter()
        .chain(root_store_program_header(report))
        .copied()
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderMismatch {
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
    pub expected_order: Vec<String>,
    pub found_order: Vec<String>,
}

impl fmt::Display for HeaderMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.missing.is_empty() {
            write!(f, "missing columns {:?}; ", self.missing)?;
        }
        if !self.unexpected.is_empty() {
            write!(f, "unexpected columns {:?}; ", self.unexpected)?;
        }
        write!(
            f,
            "expected {:?}, found {:?}",
            self.expected_order, self.found_order
        )
    }
}

pub fn check_header<S: AsRef<str>>(expected: &[&str], found: &[S]) -> Result<(), HeaderMismatch> {
    let found: Vec<&str> = found.iter().map(AsRef::as_ref).collect();
    if found == expected {
        return Ok(());
    }
    Err(HeaderMismatch {
        missing: expected
            .iter()
            .filter(|column| !found.contains(column))
            .map(|column| (*column).to_owned())
            .collect(),
        unexpected: found
            .iter()
            .filter(|column| !expected.contains(column))
            .map(|column| (*column).to_owned())
            .collect(),
        expected_order: expected.iter().map(|column| (*column).to_owned()).collect(),
        found_order: found.iter().map(|column| (*column).to_owned()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v5_has_27_date_columns() {
        assert_eq!(
            V5_HEADER.iter().filter(|c| is_v5_date_column(c)).count(),
            27
        );
    }

    #[test]
    fn matching_header_passes() {
        assert!(check_header(&PEM_HEADER, &PEM_HEADER).is_ok());
    }

    #[test]
    fn mismatch_lists_missing_and_unexpected() {
        let err = check_header(&PEM_HEADER, &["SHA-256 Fingerprint", "PEM"]).unwrap_err();
        assert_eq!(err.missing, vec!["X.509 Certificate (PEM)"]);
        assert_eq!(err.unexpected, vec!["PEM"]);
    }

    #[test]
    fn reordering_is_a_mismatch() {
        let err = check_header(
            &PEM_HEADER,
            &["X.509 Certificate (PEM)", "SHA-256 Fingerprint"],
        )
        .unwrap_err();
        assert!(err.missing.is_empty() && err.unexpected.is_empty());
    }

    #[test]
    fn mozilla_smime_has_its_own_distrust_column() {
        let report = RootStoreReport {
            program: Program::Mozilla,
            use_case: UseCase::Smime,
        };
        assert!(root_store_header(report).contains(&"Distrust for S/MIME After Date"));
    }
}
