use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::{Date, Weekday};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiMode {
    Off,
    Weekly,
    Daily,
}

impl ApiMode {
    pub fn runs_on(self, today: Date) -> bool {
        match self {
            Self::Off => false,
            Self::Weekly => today.weekday() == Weekday::Monday,
            Self::Daily => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordsMode {
    Auto,
    Api,
    V5,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Percent(f64);

impl Percent {
    pub fn fraction(self) -> f64 {
        self.0 / 100.0
    }
}

impl FromStr for Percent {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let number = s.trim().trim_end_matches('%');
        match number.parse::<f64>() {
            Ok(value) if (0.0..=100.0).contains(&value) => Ok(Self(value)),
            _ => Err(format!("{s:?} is not a percentage between 0 and 100")),
        }
    }
}

impl fmt::Display for Percent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}%", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::date;

    #[test]
    fn weekly_runs_on_mondays_only() {
        assert!(ApiMode::Weekly.runs_on(date!(2026 - 12 - 07)));
        assert!(!ApiMode::Weekly.runs_on(date!(2026 - 12 - 10)));
        assert!(ApiMode::Daily.runs_on(date!(2026 - 12 - 10)));
        assert!(!ApiMode::Off.runs_on(date!(2026 - 12 - 07)));
    }

    #[test]
    fn percent_parses_with_or_without_sign() {
        assert_eq!("2%".parse::<Percent>().unwrap().fraction(), 0.02);
        assert_eq!("0.5".parse::<Percent>().unwrap().fraction(), 0.005);
        assert!("150%".parse::<Percent>().is_err());
        assert!("lots".parse::<Percent>().is_err());
    }
}
