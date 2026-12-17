use std::fmt;
use std::str::FromStr;

use sha2::{Digest, Sha256};

use crate::schema::{V5_COLUMN_COUNT, V5_HEADER};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fingerprint([u8; 32]);

#[derive(Debug, thiserror::Error)]
#[error("invalid SHA-256 fingerprint {0:?}: expected 64 hex characters")]
pub struct InvalidFingerprint(pub String);

impl Fingerprint {
    pub fn of_der(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }
}

impl FromStr for Fingerprint {
    type Err = InvalidFingerprint;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidFingerprint(s.to_owned());
        let (pairs, []) = s.as_bytes().as_chunks::<2>() else {
            return Err(invalid());
        };
        if pairs.len() != 32 {
            return Err(invalid());
        }
        let mut bytes = [0u8; 32];
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = (hex_value(*high).ok_or_else(invalid)? << 4)
                | hex_value(*low).ok_or_else(invalid)?;
        }
        Ok(Self(bytes))
    }
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Program {
    Apple,
    Chrome,
    Microsoft,
    Mozilla,
}

impl Program {
    pub const ALL: [Program; 4] = [Self::Apple, Self::Chrome, Self::Microsoft, Self::Mozilla];

    pub fn name(self) -> &'static str {
        match self {
            Self::Apple => "Apple",
            Self::Chrome => "Chrome",
            Self::Microsoft => "Microsoft",
            Self::Mozilla => "Mozilla",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UseCase {
    TlsServerAuthentication,
    TlsClientAuthentication,
    Smime,
    Timestamping,
    CodeSigning,
    DocumentSigning,
    EncryptingFileSystem,
    IpSecurityEndSystem,
    IpSecurityIkeIntermediate,
    IpSecurityTunnelTermination,
    IpSecurityUser,
}

impl UseCase {
    pub fn label(self) -> &'static str {
        match self {
            Self::TlsServerAuthentication => "TLS Server Authentication",
            Self::TlsClientAuthentication => "TLS Client Authentication",
            Self::Smime => "S/MIME",
            Self::Timestamping => "Timestamping",
            Self::CodeSigning => "Code Signing",
            Self::DocumentSigning => "Document Signing",
            Self::EncryptingFileSystem => "Encrypting File System",
            Self::IpSecurityEndSystem => "IP Security End System",
            Self::IpSecurityIkeIntermediate => "IP Security IKE Intermediate",
            Self::IpSecurityTunnelTermination => "IP Security Tunnel Termination",
            Self::IpSecurityUser => "IP Security User",
        }
    }

    fn report_name_part(self) -> &'static str {
        match self {
            Self::TlsServerAuthentication => "TLSServerAuthentication",
            Self::TlsClientAuthentication => "TLSClientAuthentication",
            Self::Smime => "SMIME",
            Self::Timestamping => "Timestamping",
            Self::CodeSigning => "CodeSigning",
            Self::DocumentSigning => "DocumentSigning",
            Self::EncryptingFileSystem => "EncryptingFileSystem",
            Self::IpSecurityEndSystem => "IPSecurityEndSystem",
            Self::IpSecurityIkeIntermediate => "IPSecurityIKEIntermediate",
            Self::IpSecurityTunnelTermination => "IPSecurityTunnelTermination",
            Self::IpSecurityUser => "IPSecurityUser",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootStoreReport {
    pub program: Program,
    pub use_case: UseCase,
}

impl RootStoreReport {
    const fn new(program: Program, use_case: UseCase) -> Self {
        Self { program, use_case }
    }

    pub const ALL: [RootStoreReport; 18] = {
        use Program::*;
        use UseCase::*;
        [
            Self::new(Apple, TlsServerAuthentication),
            Self::new(Apple, TlsClientAuthentication),
            Self::new(Apple, Smime),
            Self::new(Apple, Timestamping),
            Self::new(Chrome, TlsServerAuthentication),
            Self::new(Microsoft, TlsServerAuthentication),
            Self::new(Microsoft, TlsClientAuthentication),
            Self::new(Microsoft, Smime),
            Self::new(Microsoft, Timestamping),
            Self::new(Microsoft, CodeSigning),
            Self::new(Microsoft, DocumentSigning),
            Self::new(Microsoft, EncryptingFileSystem),
            Self::new(Microsoft, IpSecurityEndSystem),
            Self::new(Microsoft, IpSecurityIkeIntermediate),
            Self::new(Microsoft, IpSecurityTunnelTermination),
            Self::new(Microsoft, IpSecurityUser),
            Self::new(Mozilla, TlsServerAuthentication),
            Self::new(Mozilla, Smime),
        ]
    };

    pub fn name(self) -> String {
        format!(
            "{}{}",
            self.program.name(),
            self.use_case.report_name_part()
        )
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum RecordSource {
    Api,
    V5,
}

impl RecordSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::V5 => "v5",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum V5Column {
    SalesforceRecordId = 1,
    CertificateRecordType = 5,
    AppleStatus = 7,
    ChromeStatus = 8,
    MicrosoftStatus = 9,
    MozillaStatus = 10,
    Sha256Fingerprint = 13,
    ParentSha256Fingerprint = 14,
    ValidFrom = 15,
}

impl V5Column {
    pub fn header(self) -> &'static str {
        V5_HEADER.get(self as usize).copied().unwrap_or_default()
    }
}

pub const ROOT_RECORD_TYPE: &str = "Root Certificate";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V5Record {
    values: [String; V5_COLUMN_COUNT],
}

impl V5Record {
    pub fn new(values: [String; V5_COLUMN_COUNT]) -> Self {
        Self { values }
    }

    pub fn values(&self) -> &[String; V5_COLUMN_COUNT] {
        &self.values
    }

    pub fn get(&self, column: V5Column) -> &str {
        self.values
            .get(column as usize)
            .map(String::as_str)
            .unwrap_or_default()
    }

    pub fn record_id(&self) -> &str {
        self.get(V5Column::SalesforceRecordId)
    }

    pub fn is_root(&self) -> bool {
        self.get(V5Column::CertificateRecordType) == ROOT_RECORD_TYPE
    }

    pub fn fingerprint(&self) -> Result<Fingerprint, InvalidFingerprint> {
        self.get(V5Column::Sha256Fingerprint).parse()
    }

    pub fn parent_fingerprint(&self) -> Option<Fingerprint> {
        self.get(V5Column::ParentSha256Fingerprint)
            .trim()
            .parse()
            .ok()
    }

    pub fn valid_from_year(&self) -> Option<i32> {
        self.get(V5Column::ValidFrom).get(..4)?.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "8688E58F4C7A945FADCE7F62BFEF521B82DA7DC38BFDB0163478A5FE42E57870";

    #[test]
    fn fingerprint_round_trips_as_uppercase_hex() {
        let fingerprint: Fingerprint = HEX.to_lowercase().parse().unwrap();
        assert_eq!(fingerprint.to_string(), HEX);
    }

    #[test]
    fn fingerprint_rejects_bad_input() {
        for bad in [
            "",
            "ZZ",
            &HEX[..62],
            &format!("{HEX}00"),
            &format!("{}G", &HEX[..63]),
        ] {
            assert!(bad.parse::<Fingerprint>().is_err(), "{bad}");
        }
    }

    #[test]
    fn fingerprint_order_matches_hex_order() {
        let low: Fingerprint = format!("0{}", &HEX[1..]).parse().unwrap();
        let high: Fingerprint = format!("F{}", &HEX[1..]).parse().unwrap();
        assert!(low < high);
    }

    #[test]
    fn v5_columns_match_pinned_header() {
        let expected = [
            (V5Column::SalesforceRecordId, "Salesforce Record ID"),
            (V5Column::CertificateRecordType, "Certificate Record Type"),
            (V5Column::AppleStatus, "Apple Status"),
            (V5Column::ChromeStatus, "Chrome Status"),
            (V5Column::MicrosoftStatus, "Microsoft Status"),
            (V5Column::MozillaStatus, "Mozilla Status"),
            (V5Column::Sha256Fingerprint, "SHA-256 Fingerprint"),
            (
                V5Column::ParentSha256Fingerprint,
                "Parent SHA-256 Fingerprint",
            ),
            (V5Column::ValidFrom, "Valid From (GMT)"),
        ];
        for (column, header) in expected {
            assert_eq!(column.header(), header);
        }
    }

    #[test]
    fn root_store_report_names() {
        let names: Vec<String> = RootStoreReport::ALL.iter().map(|r| r.name()).collect();
        assert!(names.contains(&"MicrosoftIPSecurityIKEIntermediate".to_owned()));
        assert!(names.contains(&"MozillaSMIME".to_owned()));
        assert_eq!(names.len(), 18);
    }
}
