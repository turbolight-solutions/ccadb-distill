use crate::model::Program;
use crate::schema::V5_HEADER;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Column {
    Pem,
    PemSource,
    RecordsWithSameFingerprint,
    RecordSource,
    VerifiedIssuers,
    AppleTrustBits,
    AppleUseCases,
    AppleEvEnabled,
    AppleAppliedConstraints,
    ChromeUseCases,
    ChromeEvEnabled,
    ChromeSctNotAfter,
    ChromePermittedDnsNames,
    MicrosoftEkus,
    MicrosoftUseCases,
    MicrosoftEvEnabled,
    MicrosoftNotBeforeDate,
    MicrosoftNotBeforeEkus,
    MicrosoftDisallowedEkus,
    MicrosoftDisabledDate,
    MicrosoftTldRestriction,
    MozillaTrustBits,
    MozillaUseCases,
    MozillaEvPolicyOids,
    MozillaDistrustTlsAfter,
    MozillaDistrustSmimeAfter,
    MozillaAppliedConstraints,
    AppleInclusionRequested,
    ChromeInclusionRequested,
    MicrosoftInclusionRequested,
    MozillaInclusionRequested,
    InclusionRequestUseCases,
    InclusionRequestCaseNumbers,
    EvAsOf,
    Anomalies,
}

impl Column {
    pub const ALL: [Column; 35] = [
        Self::Pem,
        Self::PemSource,
        Self::RecordsWithSameFingerprint,
        Self::RecordSource,
        Self::VerifiedIssuers,
        Self::AppleTrustBits,
        Self::AppleUseCases,
        Self::AppleEvEnabled,
        Self::AppleAppliedConstraints,
        Self::ChromeUseCases,
        Self::ChromeEvEnabled,
        Self::ChromeSctNotAfter,
        Self::ChromePermittedDnsNames,
        Self::MicrosoftEkus,
        Self::MicrosoftUseCases,
        Self::MicrosoftEvEnabled,
        Self::MicrosoftNotBeforeDate,
        Self::MicrosoftNotBeforeEkus,
        Self::MicrosoftDisallowedEkus,
        Self::MicrosoftDisabledDate,
        Self::MicrosoftTldRestriction,
        Self::MozillaTrustBits,
        Self::MozillaUseCases,
        Self::MozillaEvPolicyOids,
        Self::MozillaDistrustTlsAfter,
        Self::MozillaDistrustSmimeAfter,
        Self::MozillaAppliedConstraints,
        Self::AppleInclusionRequested,
        Self::ChromeInclusionRequested,
        Self::MicrosoftInclusionRequested,
        Self::MozillaInclusionRequested,
        Self::InclusionRequestUseCases,
        Self::InclusionRequestCaseNumbers,
        Self::EvAsOf,
        Self::Anomalies,
    ];

    pub const EV: [Column; 4] = [
        Self::AppleEvEnabled,
        Self::ChromeEvEnabled,
        Self::MicrosoftEvEnabled,
        Self::MozillaEvPolicyOids,
    ];

    pub fn header(self) -> &'static str {
        match self {
            Self::Pem => "X.509 Certificate (PEM)",
            Self::PemSource => "PEM Source",
            Self::RecordsWithSameFingerprint => "Records With Same Fingerprint",
            Self::RecordSource => "Record Source",
            Self::VerifiedIssuers => "Verified Issuer SHA-256 Fingerprints",
            Self::AppleTrustBits => "Apple Trust Bits",
            Self::AppleUseCases => "Apple Use Cases",
            Self::AppleEvEnabled => "Apple EV Enabled",
            Self::AppleAppliedConstraints => "Apple Applied Constraints",
            Self::ChromeUseCases => "Chrome Use Cases",
            Self::ChromeEvEnabled => "Chrome EV Enabled",
            Self::ChromeSctNotAfter => "Chrome SCT Not After (UTC)",
            Self::ChromePermittedDnsNames => "Chrome Permitted DNS Names",
            Self::MicrosoftEkus => "Microsoft EKUs",
            Self::MicrosoftUseCases => "Microsoft Use Cases",
            Self::MicrosoftEvEnabled => "Microsoft EV Enabled",
            Self::MicrosoftNotBeforeDate => "Microsoft Not Before Date",
            Self::MicrosoftNotBeforeEkus => "Microsoft Not Before EKUs",
            Self::MicrosoftDisallowedEkus => "Microsoft Disallowed EKUs",
            Self::MicrosoftDisabledDate => "Microsoft Disabled Date",
            Self::MicrosoftTldRestriction => "Microsoft TLD Restriction",
            Self::MozillaTrustBits => "Mozilla Trust Bits",
            Self::MozillaUseCases => "Mozilla Use Cases",
            Self::MozillaEvPolicyOids => "Mozilla EV Policy OIDs",
            Self::MozillaDistrustTlsAfter => "Mozilla Distrust TLS After",
            Self::MozillaDistrustSmimeAfter => "Mozilla Distrust S/MIME After",
            Self::MozillaAppliedConstraints => "Mozilla Applied Constraints",
            Self::AppleInclusionRequested => "Apple Inclusion Requested",
            Self::ChromeInclusionRequested => "Chrome Inclusion Requested",
            Self::MicrosoftInclusionRequested => "Microsoft Inclusion Requested",
            Self::MozillaInclusionRequested => "Mozilla Inclusion Requested",
            Self::InclusionRequestUseCases => "Inclusion Request Use Cases",
            Self::InclusionRequestCaseNumbers => "Inclusion Request Case Numbers",
            Self::EvAsOf => "EV As Of",
            Self::Anomalies => "Anomalies",
        }
    }

    pub fn use_cases(program: Program) -> Self {
        match program {
            Program::Apple => Self::AppleUseCases,
            Program::Chrome => Self::ChromeUseCases,
            Program::Microsoft => Self::MicrosoftUseCases,
            Program::Mozilla => Self::MozillaUseCases,
        }
    }

    pub fn inclusion_requested(program: Program) -> Self {
        match program {
            Program::Apple => Self::AppleInclusionRequested,
            Program::Chrome => Self::ChromeInclusionRequested,
            Program::Microsoft => Self::MicrosoftInclusionRequested,
            Program::Mozilla => Self::MozillaInclusionRequested,
        }
    }
}

pub fn output_header() -> Vec<&'static str> {
    V5_HEADER
        .iter()
        .copied()
        .chain(Column::ALL.iter().map(|column| column.header()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn output_header_is_unique() {
        let header = output_header();
        let unique: BTreeSet<_> = header.iter().collect();
        assert_eq!(unique.len(), header.len());
        assert_eq!(header.len(), 124);
    }
}
