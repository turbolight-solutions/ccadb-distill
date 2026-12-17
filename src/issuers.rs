use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use num_bigint::BigUint;
use x509_parser::asn1_rs::{Any, Class, FromDer, Tag};
use x509_parser::certificate::X509Certificate;
use x509_parser::public_key::PublicKey;
use x509_parser::signature_algorithm::RsaSsaPssParams;
use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo, X509Name};

use crate::model::Fingerprint;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Issuers {
    pub verified: BTreeSet<Fingerprint>,
    pub self_signed: bool,
    pub unverifiable: BTreeSet<Fingerprint>,
    pub nonstandard_encoding: bool,
    pub key_matches_but_name_differs: BTreeSet<Fingerprint>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Linkage {
    Unparseable,
    Parsed(Issuers),
}

struct Parsed<'a> {
    fingerprint: Fingerprint,
    certificate: X509Certificate<'a>,
}

pub fn link<'a>(
    certificates: impl IntoIterator<Item = (Fingerprint, &'a [u8])>,
    stated_parents: &BTreeMap<Fingerprint, BTreeSet<Fingerprint>>,
) -> BTreeMap<Fingerprint, Linkage> {
    let mut linkages = BTreeMap::new();
    let mut parsed = Vec::new();
    for (fingerprint, der) in certificates {
        match X509Certificate::from_der(der) {
            Ok(([], certificate)) => parsed.push(Parsed {
                fingerprint,
                certificate,
            }),
            _ => {
                linkages.insert(fingerprint, Linkage::Unparseable);
            }
        }
    }

    let mut by_subject: BTreeMap<NameKey<'_>, Vec<&Parsed<'_>>> = BTreeMap::new();
    for candidate in &parsed {
        by_subject
            .entry(NameKey::of(candidate.certificate.subject()))
            .or_default()
            .push(candidate);
    }
    let by_fingerprint: BTreeMap<Fingerprint, &Parsed<'_>> = parsed
        .iter()
        .map(|candidate| (candidate.fingerprint, candidate))
        .collect();
    for child in &parsed {
        let candidates = by_subject
            .get(&NameKey::of(child.certificate.issuer()))
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut issuers = issuers_of(child, candidates);
        issuers.key_matches_but_name_differs = stated_parents
            .get(&child.fingerprint)
            .into_iter()
            .flatten()
            .filter_map(|parent| by_fingerprint.get(parent))
            .filter(|parent| {
                NameKey::of(parent.certificate.subject()) != NameKey::of(child.certificate.issuer())
            })
            .filter(|parent| verify(&child.certificate, parent.certificate.public_key()).verified())
            .map(|parent| parent.fingerprint)
            .collect();
        linkages.insert(child.fingerprint, Linkage::Parsed(issuers));
    }
    linkages
}

fn issuers_of(child: &Parsed<'_>, candidates: &[&Parsed<'_>]) -> Issuers {
    let mut issuers = Issuers::default();
    let overlapping = candidates
        .iter()
        .filter(|candidate| validity_overlaps(&child.certificate, &candidate.certificate));
    for candidate in overlapping {
        let verification = verify(&child.certificate, candidate.certificate.public_key());
        if verification == Verification::VerifiedNonstandard {
            issuers.nonstandard_encoding = true;
        }
        match verification {
            Verification::Verified | Verification::VerifiedNonstandard
                if candidate.fingerprint == child.fingerprint =>
            {
                issuers.self_signed = true;
            }
            Verification::Verified | Verification::VerifiedNonstandard => {
                issuers.verified.insert(candidate.fingerprint);
            }
            Verification::Unsupported => {
                issuers.unverifiable.insert(candidate.fingerprint);
            }
            Verification::Failed => {}
        }
    }
    issuers
}

fn validity_overlaps(a: &X509Certificate<'_>, b: &X509Certificate<'_>) -> bool {
    let (a, b) = (a.validity(), b.validity());
    a.not_before.timestamp() <= b.not_after.timestamp()
        && b.not_before.timestamp() <= a.not_after.timestamp()
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct NameKey<'a>(Vec<Vec<AttributeKey<'a>>>);

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct AttributeKey<'a> {
    attribute_type: &'a [u8],
    value_type: ValueType,
    value: Vec<u8>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum ValueType {
    DirectoryString,
    Other {
        class: u8,
        constructed: bool,
        tag: u32,
    },
}

const DIRECTORY_STRING_TAGS: [Tag; 5] = [
    Tag::PrintableString,
    Tag::Utf8String,
    Tag::TeletexString,
    Tag::UniversalString,
    Tag::BmpString,
];

impl<'a> NameKey<'a> {
    fn of(name: &'a X509Name<'_>) -> Self {
        Self(
            name.iter()
                .map(|rdn| {
                    let mut attributes: Vec<AttributeKey<'a>> = rdn
                        .iter()
                        .map(|attribute| AttributeKey {
                            attribute_type: attribute.attr_type().as_bytes(),
                            value_type: ValueType::of(attribute.attr_value()),
                            value: case_folded(attribute.attr_value()),
                        })
                        .collect();
                    attributes.sort_unstable();
                    attributes
                })
                .collect(),
        )
    }
}

impl ValueType {
    fn of(value: &Any<'_>) -> Self {
        let header = &value.header;
        let is_directory_string = header.class() == Class::Universal
            && !header.is_constructed()
            && DIRECTORY_STRING_TAGS.contains(&header.tag());
        if is_directory_string {
            Self::DirectoryString
        } else {
            Self::Other {
                class: header.class() as u8,
                constructed: header.is_constructed(),
                tag: header.tag().0,
            }
        }
    }
}

fn case_folded(value: &Any<'_>) -> Vec<u8> {
    let header = &value.header;
    let unit_len = if header.class() != Class::Universal || header.is_constructed() {
        None
    } else {
        match header.tag() {
            Tag::PrintableString | Tag::Utf8String | Tag::TeletexString | Tag::Ia5String => Some(1),
            Tag::BmpString => Some(2),
            Tag::UniversalString => Some(4),
            _ => None,
        }
    };
    match unit_len {
        Some(unit_len) if value.data.len().is_multiple_of(unit_len) => value
            .data
            .chunks_exact(unit_len)
            .flat_map(|unit| {
                let is_ascii = unit
                    .split_last()
                    .is_some_and(|(_, high)| high.iter().all(|byte| *byte == 0));
                unit.iter().map(move |byte| {
                    if is_ascii {
                        byte.to_ascii_lowercase()
                    } else {
                        *byte
                    }
                })
            })
            .collect(),
        _ => value.data.to_vec(),
    }
}

#[derive(PartialEq, Eq)]
enum Verification {
    Verified,
    VerifiedNonstandard,
    Failed,
    Unsupported,
}

impl Verification {
    fn verified(&self) -> bool {
        matches!(self, Self::Verified | Self::VerifiedNonstandard)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy)]
enum Scheme {
    RsaPkcs1(Hash),
    RsaPss(Hash),
    Ecdsa(Hash),
    Ed25519,
}

#[derive(Clone, Copy)]
enum Curve {
    P256,
    P384,
    P521,
}

#[derive(Clone, Copy)]
enum Key {
    Rsa { bits: usize },
    Ec(Curve),
    Ed25519,
}

const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const MGF1: &str = "1.2.840.113549.1.1.8";
const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
const SHA1_WITH_RSA_OIW: &str = "1.3.14.3.2.29";
const SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const ECDSA_WITH_SHA1: &str = "1.2.840.10045.4.1";
const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";
const ED25519: &str = "1.3.101.112";
const P256: &str = "1.2.840.10045.3.1.7";
const P384: &str = "1.3.132.0.34";
const P521: &str = "1.3.132.0.35";
const SHA1: &str = "1.3.14.3.2.26";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA384: &str = "2.16.840.1.101.3.4.2.2";
const SHA512: &str = "2.16.840.1.101.3.4.2.3";

impl Hash {
    fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            SHA1 => Some(Self::Sha1),
            SHA256 => Some(Self::Sha256),
            SHA384 => Some(Self::Sha384),
            SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    fn digest_info_prefix_without_null(self) -> &'static [u8] {
        match self {
            Self::Sha1 => &[
                0x30, 0x1f, 0x30, 0x07, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x04, 0x14,
            ],
            Self::Sha256 => &[
                0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x3f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x4f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x04, 0x40,
            ],
        }
    }

    fn digest(self, message: &[u8]) -> digest::Digest {
        let algorithm = match self {
            Self::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        };
        digest::digest(algorithm, message)
    }

    fn output_len(self) -> u32 {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

impl Scheme {
    fn of(algorithm: &AlgorithmIdentifier<'_>) -> Option<Self> {
        match algorithm.algorithm.to_id_string().as_str() {
            SHA1_WITH_RSA | SHA1_WITH_RSA_OIW => Some(Self::RsaPkcs1(Hash::Sha1)),
            SHA256_WITH_RSA => Some(Self::RsaPkcs1(Hash::Sha256)),
            SHA384_WITH_RSA => Some(Self::RsaPkcs1(Hash::Sha384)),
            SHA512_WITH_RSA => Some(Self::RsaPkcs1(Hash::Sha512)),
            RSASSA_PSS => standard_pss_hash(algorithm.parameters.as_ref()?).map(Self::RsaPss),
            ECDSA_WITH_SHA1 => Some(Self::Ecdsa(Hash::Sha1)),
            ECDSA_WITH_SHA256 => Some(Self::Ecdsa(Hash::Sha256)),
            ECDSA_WITH_SHA384 => Some(Self::Ecdsa(Hash::Sha384)),
            ECDSA_WITH_SHA512 => Some(Self::Ecdsa(Hash::Sha512)),
            ED25519 => Some(Self::Ed25519),
            _ => None,
        }
    }

    fn fits(self, key: Key) -> bool {
        matches!(
            (self, key),
            (Self::RsaPkcs1(_) | Self::RsaPss(_), Key::Rsa { .. })
                | (Self::Ecdsa(_), Key::Ec(_))
                | (Self::Ed25519, Key::Ed25519)
        )
    }
}

fn standard_pss_hash(parameters: &Any<'_>) -> Option<Hash> {
    let parameters = RsaSsaPssParams::try_from(parameters).ok()?;
    let hash = Hash::from_oid(&parameters.hash_algorithm_oid().to_id_string())?;
    let mask = parameters.mask_gen_algorithm().ok()?;
    let standard = mask.mgf.to_id_string() == MGF1
        && Hash::from_oid(&mask.hash.to_id_string()) == Some(hash)
        && parameters.salt_length() == hash.output_len()
        && parameters.trailer_field() == 1;
    standard.then_some(hash)
}

impl Key {
    fn of(spki: &SubjectPublicKeyInfo<'_>) -> Option<Self> {
        match spki.algorithm.algorithm.to_id_string().as_str() {
            RSA_ENCRYPTION => match spki.parsed().ok()? {
                PublicKey::RSA(rsa) => Some(Self::Rsa {
                    bits: bit_length(rsa.modulus),
                }),
                _ => None,
            },
            EC_PUBLIC_KEY => {
                let curve = spki.algorithm.parameters.as_ref()?.as_oid().ok()?;
                match curve.to_id_string().as_str() {
                    P256 => Some(Self::Ec(Curve::P256)),
                    P384 => Some(Self::Ec(Curve::P384)),
                    P521 => Some(Self::Ec(Curve::P521)),
                    _ => None,
                }
            }
            ED25519 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

fn bit_length(unsigned_big_endian: &[u8]) -> usize {
    let mut significant = unsigned_big_endian.iter().skip_while(|byte| **byte == 0);
    match significant.next() {
        Some(first) => significant
            .count()
            .saturating_mul(8)
            .saturating_add((u8::BITS - first.leading_zeros()) as usize),
        None => 0,
    }
}

fn algorithm(scheme: Scheme, key: Key) -> Option<&'static dyn VerificationAlgorithm> {
    use Hash::*;
    match (scheme, key) {
        (Scheme::RsaPkcs1(hash), Key::Rsa { bits }) if (1024..=8192).contains(&bits) => {
            match hash {
                Sha1 => Some(&signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY),
                Sha256 => Some(&signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY),
                Sha384 if bits >= 2048 => Some(&signature::RSA_PKCS1_2048_8192_SHA384),
                Sha384 => None,
                Sha512 => Some(&signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY),
            }
        }
        (Scheme::RsaPss(hash), Key::Rsa { bits }) if (2048..=8192).contains(&bits) => match hash {
            Sha1 => None,
            Sha256 => Some(&signature::RSA_PSS_2048_8192_SHA256),
            Sha384 => Some(&signature::RSA_PSS_2048_8192_SHA384),
            Sha512 => Some(&signature::RSA_PSS_2048_8192_SHA512),
        },
        (Scheme::Ecdsa(hash), Key::Ec(curve)) => match (curve, hash) {
            (Curve::P256, Sha1) => Some(&signature::ECDSA_P256_SHA1_ASN1),
            (Curve::P256, Sha256) => Some(&signature::ECDSA_P256_SHA256_ASN1),
            (Curve::P256, Sha384) => Some(&signature::ECDSA_P256_SHA384_ASN1),
            (Curve::P256, Sha512) => Some(&signature::ECDSA_P256_SHA512_ASN1),
            (Curve::P384, Sha1) => None,
            (Curve::P384, Sha256) => Some(&signature::ECDSA_P384_SHA256_ASN1),
            (Curve::P384, Sha384) => Some(&signature::ECDSA_P384_SHA384_ASN1),
            (Curve::P384, Sha512) => Some(&signature::ECDSA_P384_SHA512_ASN1),
            (Curve::P521, Sha1) => Some(&signature::ECDSA_P521_SHA1_ASN1),
            (Curve::P521, Sha256) => Some(&signature::ECDSA_P521_SHA256_ASN1),
            (Curve::P521, Sha384) => Some(&signature::ECDSA_P521_SHA384_ASN1),
            (Curve::P521, Sha512) => Some(&signature::ECDSA_P521_SHA512_ASN1),
        },
        (Scheme::Ed25519, Key::Ed25519) => Some(&signature::ED25519),
        _ => None,
    }
}

fn verify(child: &X509Certificate<'_>, issuer_key: &SubjectPublicKeyInfo<'_>) -> Verification {
    let (Some(scheme), Some(key)) = (Scheme::of(&child.signature_algorithm), Key::of(issuer_key))
    else {
        return Verification::Unsupported;
    };
    if !scheme.fits(key) {
        return Verification::Failed;
    }
    let Some(algorithm) = algorithm(scheme, key) else {
        return Verification::Unsupported;
    };
    let message = child.tbs_certificate.as_ref();
    let signature = &child.signature_value.data;
    let public_key = UnparsedPublicKey::new(algorithm, &issuer_key.subject_public_key.data);
    if public_key.verify(message, signature).is_ok() {
        return Verification::Verified;
    }
    match scheme {
        Scheme::RsaPkcs1(hash)
            if rsa_pkcs1_without_null_verifies(hash, issuer_key, message, signature) =>
        {
            Verification::VerifiedNonstandard
        }
        _ => Verification::Failed,
    }
}

fn rsa_pkcs1_without_null_verifies(
    hash: Hash,
    issuer_key: &SubjectPublicKeyInfo<'_>,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(PublicKey::RSA(rsa)) = issuer_key.parsed() else {
        return false;
    };
    let modulus = BigUint::from_bytes_be(rsa.modulus);
    let Ok(length) = usize::try_from(modulus.bits().div_ceil(8)) else {
        return false;
    };
    let signature_value = BigUint::from_bytes_be(signature);
    if signature.len() != length || signature_value >= modulus {
        return false;
    }
    let recovered = signature_value
        .modpow(&BigUint::from_bytes_be(rsa.exponent), &modulus)
        .to_bytes_be();
    let Some(leading_zeros) = length.checked_sub(recovered.len()) else {
        return false;
    };
    let digest = hash.digest(message);
    let digest_info = [hash.digest_info_prefix_without_null(), digest.as_ref()].concat();
    let Some(padding) = length
        .checked_sub(digest_info.len())
        .and_then(|rest| rest.checked_sub(3))
        .filter(|padding| *padding >= 8)
    else {
        return false;
    };
    let expected = std::iter::repeat_n(0x00, 1)
        .chain([0x01])
        .chain(std::iter::repeat_n(0xff, padding))
        .chain([0x00])
        .chain(digest_info);
    std::iter::repeat_n(0x00, leading_zeros)
        .chain(recovered)
        .eq(expected)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
        Ed25519KeyPair, KeyPair,
    };

    use super::*;
    use crate::test_fixtures;

    const PRINTABLE: u8 = 0x13;
    const UTF8: u8 = 0x0C;
    const TELETEX: u8 = 0x14;
    const IA5: u8 = 0x16;
    const BMP: u8 = 0x1E;
    const UNIVERSAL: u8 = 0x1C;
    const OCTET_STRING: u8 = 0x04;
    const COMMON_NAME: u8 = 3;
    const ORGANIZATION: u8 = 10;

    const EC_PUBLIC_KEY_OID: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    const P256_OID: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    const P384_OID: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
    const ECDSA_SHA256_OID: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    const ECDSA_SHA384_OID: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
    const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
    const SHA256_WITH_RSA_OID: &[u8] = &[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
    ];
    const MD5_WITH_RSA_OID: &[u8] = &[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04,
    ];

    const ACTALIS_ROOT: &str = "55926084";
    const ACTALIS_G2: &str = "92D76D32";
    const TUNTRUST_ROOT: &str = "2E44102A";
    const TUNTRUST_QUALIFIED: &str = "21C266BC";
    const AMAZON_ROOT: &str = "8ECDE688";
    const AMAZON_CROSS: &str = "87DCD4DC";
    const EPKI_ROOT_SHA1: &str = "C0A6F4DC";
    const CERTUM_ROOT_SHA512: &str = "9F8B0513";

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let length = content.len().to_be_bytes();
        let leading_zeros = length.iter().take_while(|byte| **byte == 0).count();
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            out.push(0x80 | (length.len() - leading_zeros) as u8);
            out.extend(&length[leading_zeros..]);
        }
        out.extend(content);
        out
    }

    fn bit_string(bytes: &[u8]) -> Vec<u8> {
        tlv(0x03, &[&[0][..], bytes].concat())
    }

    fn name(rdns: &[&[(u8, u8, &str)]]) -> Vec<u8> {
        let rdns: Vec<u8> = rdns
            .iter()
            .flat_map(|attributes| {
                let set: Vec<u8> = attributes
                    .iter()
                    .flat_map(|(attribute, tag, value)| {
                        tlv(
                            0x30,
                            &[
                                &[0x06, 0x03, 0x55, 0x04, *attribute][..],
                                &tlv(*tag, value.as_bytes()),
                            ]
                            .concat(),
                        )
                    })
                    .collect();
                tlv(0x31, &set)
            })
            .collect();
        tlv(0x30, &rdns)
    }

    fn names_match(a: &[u8], b: &[u8]) -> bool {
        let (_, a) = X509Name::from_der(a).unwrap();
        let (_, b) = X509Name::from_der(b).unwrap();
        NameKey::of(&a) == NameKey::of(&b)
    }

    fn linkage(certificates: &[&[u8]], of: &[u8]) -> Issuers {
        linkage_with_parents(certificates, of, &BTreeMap::new())
    }

    fn linkage_with_parents(
        certificates: &[&[u8]],
        of: &[u8],
        stated_parents: &BTreeMap<Fingerprint, BTreeSet<Fingerprint>>,
    ) -> Issuers {
        let mut linkages = link(
            certificates
                .iter()
                .map(|der| (Fingerprint::of_der(der), *der)),
            stated_parents,
        );
        match linkages.remove(&Fingerprint::of_der(of)) {
            Some(Linkage::Parsed(issuers)) => issuers,
            other => panic!("{other:?}"),
        }
    }

    fn issued_by(issuers: &[&[u8]]) -> BTreeSet<Fingerprint> {
        issuers.iter().map(|der| Fingerprint::of_der(der)).collect()
    }

    fn replace_last(der: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let at = der
            .windows(from.len())
            .rposition(|window| window == from)
            .unwrap();
        [&der[..at], to, &der[at + from.len()..]].concat()
    }

    enum Signer {
        Ecdsa {
            key: EcdsaKeyPair,
            curve: &'static [u8],
            algorithm: &'static [u8],
        },
        Ed25519(Ed25519KeyPair),
    }

    impl Signer {
        fn p256() -> Self {
            Self::Ecdsa {
                key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
                curve: P256_OID,
                algorithm: ECDSA_SHA256_OID,
            }
        }

        fn p384() -> Self {
            Self::Ecdsa {
                key: EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap(),
                curve: P384_OID,
                algorithm: ECDSA_SHA384_OID,
            }
        }

        fn ed25519() -> Self {
            Self::Ed25519(Ed25519KeyPair::generate().unwrap())
        }

        fn spki(&self) -> Vec<u8> {
            let (algorithm, key) = match self {
                Self::Ecdsa { key, curve, .. } => (
                    [EC_PUBLIC_KEY_OID, curve].concat(),
                    key.public_key().as_ref().to_vec(),
                ),
                Self::Ed25519(key) => (ED25519_OID.to_vec(), key.public_key().as_ref().to_vec()),
            };
            tlv(0x30, &[tlv(0x30, &algorithm), bit_string(&key)].concat())
        }

        fn algorithm(&self) -> Vec<u8> {
            match self {
                Self::Ecdsa { algorithm, .. } => tlv(0x30, algorithm),
                Self::Ed25519(_) => tlv(0x30, ED25519_OID),
            }
        }

        fn sign(&self, message: &[u8]) -> Vec<u8> {
            match self {
                Self::Ecdsa { key, .. } => key
                    .sign(&SystemRandom::new(), message)
                    .unwrap()
                    .as_ref()
                    .to_vec(),
                Self::Ed25519(key) => key.sign(message).as_ref().to_vec(),
            }
        }
    }

    fn issue(subject: &str, subject_key: &Signer, issuer: &str, issuer_key: &Signer) -> Vec<u8> {
        let common_name = |value: &str| name(&[&[(COMMON_NAME, UTF8, value)]]);
        let tbs = tlv(
            0x30,
            &[
                vec![0xA0, 0x03, 0x02, 0x01, 0x02],
                vec![0x02, 0x01, 0x01],
                issuer_key.algorithm(),
                common_name(issuer),
                tlv(
                    0x30,
                    &[tlv(0x17, b"200101000000Z"), tlv(0x17, b"400101000000Z")].concat(),
                ),
                common_name(subject),
                subject_key.spki(),
            ]
            .concat(),
        );
        let signature = issuer_key.sign(&tbs);
        tlv(
            0x30,
            &[tbs, issuer_key.algorithm(), bit_string(&signature)].concat(),
        )
    }

    #[test]
    fn rsa_intermediates_link_to_their_roots() {
        let certificates: Vec<Vec<u8>> = [
            ACTALIS_ROOT,
            ACTALIS_G2,
            TUNTRUST_ROOT,
            TUNTRUST_QUALIFIED,
            EPKI_ROOT_SHA1,
            CERTUM_ROOT_SHA512,
        ]
        .map(test_fixtures::certificate)
        .to_vec();
        let all: Vec<&[u8]> = certificates.iter().map(Vec::as_slice).collect();
        let [
            actalis_root,
            actalis_g2,
            tuntrust_root,
            tuntrust_qualified,
            epki,
            certum,
        ] = all[..]
        else {
            panic!("expected six fixture certificates")
        };

        let g2 = linkage(&all, actalis_g2);
        assert_eq!(g2.verified, issued_by(&[actalis_root]));
        assert!(!g2.self_signed && g2.unverifiable.is_empty());
        assert_eq!(
            linkage(&all, tuntrust_qualified).verified,
            issued_by(&[tuntrust_root])
        );
        for root in [actalis_root, tuntrust_root, epki, certum] {
            let root = linkage(&all, root);
            assert!(root.self_signed && root.verified.is_empty() && root.unverifiable.is_empty());
        }
    }

    #[test]
    fn cross_certificate_sharing_the_root_key_verifies_the_root() {
        let root = test_fixtures::certificate(AMAZON_ROOT);
        let cross = test_fixtures::certificate(AMAZON_CROSS);
        let all: &[&[u8]] = &[&root, &cross];

        let root_linkage = linkage(all, &root);
        assert!(root_linkage.self_signed);
        assert_eq!(root_linkage.verified, issued_by(&[&cross]));
        let cross_linkage = linkage(all, &cross);
        assert_eq!(cross_linkage, Issuers::default());
    }

    #[test]
    fn tampered_signature_does_not_verify() {
        let root = test_fixtures::certificate(ACTALIS_ROOT);
        let mut child = test_fixtures::certificate(ACTALIS_G2);
        *child.last_mut().unwrap() ^= 1;
        assert_eq!(linkage(&[&root, &child], &child), Issuers::default());
    }

    #[test]
    fn unsupported_signature_algorithm_is_unverifiable() {
        let root = test_fixtures::certificate(ACTALIS_ROOT);
        let child = replace_last(
            &test_fixtures::certificate(ACTALIS_G2),
            SHA256_WITH_RSA_OID,
            MD5_WITH_RSA_OID,
        );
        let issuers = linkage(&[&root, &child], &child);
        assert!(issuers.verified.is_empty());
        assert_eq!(issuers.unverifiable, issued_by(&[&root]));
    }

    #[test]
    fn issuer_validity_must_overlap() {
        let expired_root = replace_last(
            &test_fixtures::certificate(ACTALIS_ROOT),
            b"\x17\x0d300922112202Z",
            b"\x17\x0d100922112202Z",
        );
        let child = test_fixtures::certificate(ACTALIS_G2);
        assert_eq!(
            linkage(&[&expired_root, &child], &child),
            Issuers::default()
        );
    }

    #[test]
    fn garbage_and_trailing_data_are_unparseable() {
        let mut trailing = test_fixtures::certificate(ACTALIS_ROOT);
        trailing.push(0);
        let garbage: &[u8] = b"not a certificate";
        let linkages = link(
            [
                (Fingerprint::of_der(garbage), garbage),
                (Fingerprint::of_der(&trailing), trailing.as_slice()),
            ],
            &BTreeMap::new(),
        );
        assert!(linkages.values().all(|l| *l == Linkage::Unparseable));
        assert_eq!(linkages.len(), 2);
    }

    #[test]
    fn ecdsa_and_ed25519_chains_verify() {
        let p384_root = Signer::p384();
        let p256_intermediate = Signer::p256();
        let ed25519_root = Signer::ed25519();
        let root = issue("Root", &p384_root, "Root", &p384_root);
        let intermediate = issue("Intermediate", &p256_intermediate, "Root", &p384_root);
        let leaf = issue("Leaf", &ed25519_root, "Intermediate", &p256_intermediate);
        let ed_root = issue("Ed Root", &ed25519_root, "Ed Root", &ed25519_root);
        let all: &[&[u8]] = &[&root, &intermediate, &leaf, &ed_root];

        assert!(linkage(all, &root).self_signed);
        assert!(linkage(all, &ed_root).self_signed);
        assert_eq!(linkage(all, &intermediate).verified, issued_by(&[&root]));
        assert_eq!(linkage(all, &leaf).verified, issued_by(&[&intermediate]));
    }

    #[test]
    fn same_name_with_a_different_key_is_not_an_issuer() {
        let (old_key, new_key) = (Signer::p256(), Signer::p256());
        let old_root = issue("Root", &old_key, "Root", &old_key);
        let new_root = issue("Root", &new_key, "Root", &new_key);
        let child = issue("Child", &old_key, "Root", &old_key);
        let all: &[&[u8]] = &[&old_root, &new_root, &child];

        assert_eq!(linkage(all, &child).verified, issued_by(&[&old_root]));
        let old = linkage(all, &old_root);
        assert!(old.self_signed && old.verified.is_empty());
    }

    fn cca_india_root() -> Vec<u8> {
        crate::cert::decode(include_str!(
            "../tests/fixtures/certs/cca-india-2015-spl.pem"
        ))
        .unwrap()
    }

    #[test]
    fn rsa_digest_info_without_null_parameters_verifies_as_nonstandard() {
        let root = cca_india_root();
        let issuers = linkage(&[&root], &root);
        assert!(issuers.self_signed && issuers.nonstandard_encoding);
        assert!(issuers.verified.is_empty() && issuers.unverifiable.is_empty());

        let standard = test_fixtures::certificate(ACTALIS_ROOT);
        assert!(!linkage(&[&standard], &standard).nonstandard_encoding);

        let mut tampered = root.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(linkage(&[&tampered], &tampered), Issuers::default());
    }

    #[test]
    fn stated_parent_whose_key_signed_under_another_name_is_reported() {
        let (root_key, child_key, other_key) = (Signer::p256(), Signer::p256(), Signer::p256());
        let root = issue("Root CA - 03", &root_key, "Root CA - 03", &root_key);
        let child = issue("Child", &child_key, "Root CA-03", &root_key);
        let other = issue("Other Root", &other_key, "Other Root", &other_key);
        let all: &[&[u8]] = &[&root, &child, &other];
        let parents = |parent: &[u8]| {
            BTreeMap::from([(
                Fingerprint::of_der(&child),
                BTreeSet::from([Fingerprint::of_der(parent)]),
            )])
        };

        let issuers = linkage_with_parents(all, &child, &parents(&root));
        assert!(issuers.verified.is_empty());
        assert_eq!(issuers.key_matches_but_name_differs, issued_by(&[&root]));
        assert!(
            linkage_with_parents(all, &child, &parents(&other))
                .key_matches_but_name_differs
                .is_empty()
        );
    }

    #[test]
    fn directory_string_tags_are_interchangeable() {
        let utf8 = name(&[&[(COMMON_NAME, UTF8, "CA")]]);
        assert!(names_match(
            &utf8,
            &name(&[&[(COMMON_NAME, PRINTABLE, "CA")]])
        ));
        assert!(names_match(
            &utf8,
            &name(&[&[(COMMON_NAME, TELETEX, "CA")]])
        ));
        assert!(!names_match(&utf8, &name(&[&[(COMMON_NAME, IA5, "CA")]])));
        assert!(!names_match(&utf8, &name(&[&[(ORGANIZATION, UTF8, "CA")]])));
    }

    #[test]
    fn non_directory_string_tags_must_match_exactly() {
        let ia5 = name(&[&[(COMMON_NAME, IA5, "CA")]]);
        assert!(names_match(&ia5, &name(&[&[(COMMON_NAME, IA5, "CA")]])));
        assert!(!names_match(
            &ia5,
            &name(&[&[(COMMON_NAME, PRINTABLE, "CA")]])
        ));
    }

    fn common_name(tag: u8, value: &[u8]) -> Vec<u8> {
        tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[&[0x06, 0x03, 0x55, 0x04, COMMON_NAME][..], &tlv(tag, value)].concat(),
                ),
            ),
        )
    }

    fn values_match(a: (u8, &[u8]), b: (u8, &[u8])) -> bool {
        names_match(&common_name(a.0, a.1), &common_name(b.0, b.1))
    }

    fn ucs(text: &str, unit_len: usize) -> Vec<u8> {
        text.chars()
            .flat_map(|c| (c as u32).to_be_bytes()[4 - unit_len..].to_vec())
            .collect()
    }

    #[test]
    fn ascii_letters_match_case_insensitively() {
        assert!(values_match(
            (UTF8, b"UniTrust CA"),
            (PRINTABLE, b"Unitrust ca")
        ));
        assert!(values_match((TELETEX, b"CA"), (UTF8, b"ca")));
        assert!(values_match((IA5, b"Example.COM"), (IA5, b"example.com")));
        assert!(values_match((BMP, &ucs("CA", 2)), (BMP, &ucs("ca", 2))));
        assert!(values_match(
            (UNIVERSAL, &ucs("CA", 4)),
            (UNIVERSAL, &ucs("ca", 4))
        ));
        assert!(!values_match((IA5, b"CA"), (UTF8, b"ca")));
        assert!(!values_match((OCTET_STRING, b"CA"), (OCTET_STRING, b"ca")));
    }

    #[test]
    fn only_ascii_code_units_are_folded() {
        assert!(!values_match(
            (UTF8, "É".as_bytes()),
            (UTF8, "é".as_bytes())
        ));
        assert!(values_match(
            (UTF8, "ÉA".as_bytes()),
            (UTF8, "Éa".as_bytes())
        ));
        assert!(!values_match(
            (BMP, &ucs("\u{4100}", 2)),
            (BMP, &ucs("\u{6100}", 2))
        ));
        assert!(!values_match(
            (UNIVERSAL, &[0x00, 0x41, 0x00, 0x00][..]),
            (UNIVERSAL, &[0x00, 0x61, 0x00, 0x00][..]),
        ));
        assert!(!values_match(
            (BMP, &[0x00, 0x41, 0x00]),
            (BMP, &[0x00, 0x61, 0x00])
        ));
    }

    #[test]
    fn multi_valued_rdns_match_in_any_order_but_rdn_order_matters() {
        let cn = (COMMON_NAME, UTF8, "CA");
        let o = (ORGANIZATION, PRINTABLE, "Org");
        let o_utf8 = (ORGANIZATION, UTF8, "Org");
        let multi = name(&[&[cn, o]]);
        assert!(names_match(&multi, &name(&[&[o_utf8, cn]])));
        assert!(!names_match(&multi, &name(&[&[cn], &[o]])));
        assert!(!names_match(&name(&[&[cn], &[o]]), &name(&[&[o], &[cn]])));
    }

    #[test]
    fn rsa_modulus_bit_length() {
        assert_eq!(bit_length(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(bit_length(&[0x01]), 1);
        assert_eq!(bit_length(&[0x00, 0x00]), 0);
        assert_eq!(bit_length(&[]), 0);
    }
}
