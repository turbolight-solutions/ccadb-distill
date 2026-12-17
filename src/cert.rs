use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::model::Fingerprint;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";
const LINE_LENGTH: usize = 64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PemError {
    #[error("not a single PEM certificate block")]
    NotSingleBlock,
    #[error("PEM body is not valid base64")]
    Base64,
    #[error("PEM hashes to {actual}, but is listed as {listed}")]
    FingerprintMismatch {
        listed: Fingerprint,
        actual: Fingerprint,
    },
}

pub fn decode(pem: &str) -> Result<Vec<u8>, PemError> {
    let body = pem
        .trim()
        .strip_prefix(BEGIN)
        .and_then(|rest| rest.strip_suffix(END))
        .filter(|body| !body.contains("-----"))
        .ok_or(PemError::NotSingleBlock)?;
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD.decode(compact).map_err(|_| PemError::Base64)
}

pub fn decode_verified(pem: &str, listed: Fingerprint) -> Result<Vec<u8>, PemError> {
    let der = decode(pem)?;
    let actual = Fingerprint::of_der(&der);
    if actual == listed {
        Ok(der)
    } else {
        Err(PemError::FingerprintMismatch { listed, actual })
    }
}

pub fn encode(der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut pem =
        String::with_capacity(body.len() + body.len() / LINE_LENGTH + BEGIN.len() + END.len() + 2);
    pem.push_str(BEGIN);
    pem.push('\n');
    for line in body.as_bytes().chunks(LINE_LENGTH) {
        pem.extend(line.iter().map(|&byte| char::from(byte)));
        pem.push('\n');
    }
    pem.push_str(END);
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    const DER: &[u8] =
        b"not really a certificate, but long enough to need more than one line of base64";

    #[test]
    fn round_trip_with_64_character_lines() {
        let pem = encode(DER);
        assert!(
            pem.lines()
                .all(|line| line.len() <= LINE_LENGTH || line.starts_with("-----"))
        );
        assert_eq!(decode(&pem).unwrap(), DER);
    }

    #[test]
    fn whitespace_and_line_endings_are_ignored() {
        let pem = encode(DER).replace('\n', "\r\n  ");
        assert_eq!(decode(&pem).unwrap(), DER);
    }

    #[test]
    fn fingerprint_must_match() {
        let pem = encode(DER);
        assert!(decode_verified(&pem, Fingerprint::of_der(DER)).is_ok());
        let wrong = Fingerprint::of_der(b"other");
        assert!(matches!(
            decode_verified(&pem, wrong),
            Err(PemError::FingerprintMismatch { .. })
        ));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(decode("hello"), Err(PemError::NotSingleBlock));
        assert_eq!(
            decode(&format!("{BEGIN}\n!!!\n{END}")),
            Err(PemError::Base64)
        );
        let two = format!("{}\n{}", encode(DER), encode(DER));
        assert_eq!(decode(&two), Err(PemError::NotSingleBlock));
    }
}
