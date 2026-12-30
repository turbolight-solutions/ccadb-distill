use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{Date, OffsetDateTime, PrimitiveDateTime, UtcOffset};

pub const LIST_SEPARATOR: &str = ";";

const ISO_DATE: &[BorrowedFormatItem<'_>] = format_description!("[year]-[month]-[day]");
const ISO_UTC_DATE_TIME: &[BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
const V5_DATE: &[BorrowedFormatItem<'_>] = format_description!("[year].[month].[day]");
const US_DATE: &[BorrowedFormatItem<'_>] =
    format_description!("[month padding:none]/[day padding:none]/[year]");

#[derive(Debug, thiserror::Error)]
pub enum FormatError {
    #[error("unrecognised date {0:?}")]
    Date(String),
    #[error("unrecognised Unix timestamp {0:?}")]
    Timestamp(String),
    #[error("expected true or false, found {0:?}")]
    Boolean(String),
}

pub fn date(date: Date) -> String {
    date.format(ISO_DATE).unwrap_or_default()
}

pub fn utc_date_time(at: OffsetDateTime) -> String {
    let utc = at.to_offset(UtcOffset::UTC);
    PrimitiveDateTime::new(utc.date(), utc.time())
        .format(ISO_UTC_DATE_TIME)
        .unwrap_or_default()
}

fn reformat_date(value: &str, from: &[BorrowedFormatItem<'_>]) -> Result<String, FormatError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    Date::parse(value, from)
        .map(date)
        .map_err(|_| FormatError::Date(value.to_owned()))
}

pub fn v5_date_to_iso(value: &str) -> Result<String, FormatError> {
    reformat_date(value, V5_DATE)
}

pub fn checked_iso_date(value: &str) -> Result<String, FormatError> {
    reformat_date(value, ISO_DATE)
}

pub fn us_date_to_iso(value: &str) -> Result<String, FormatError> {
    reformat_date(value, US_DATE)
}

pub fn unix_seconds_to_iso(value: &str) -> Result<String, FormatError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    value
        .parse::<i64>()
        .ok()
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
        .map(utc_date_time)
        .ok_or_else(|| FormatError::Timestamp(value.to_owned()))
}

pub fn boolean(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

pub fn parse_boolean(value: &str) -> Result<bool, FormatError> {
    match value.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(FormatError::Boolean(other.to_owned())),
    }
}

pub fn sorted_list<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    let mut items: Vec<&str> = items
        .into_iter()
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    items.sort_unstable();
    items.dedup();
    items.join(LIST_SEPARATOR)
}

pub fn list_items(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(LIST_SEPARATOR)
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

pub fn normalise_list(value: &str) -> String {
    sorted_list(list_items(value))
}

pub fn text(value: &str) -> String {
    value.trim().replace("\r\n", "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v5_dates_become_iso_8601() {
        assert_eq!(v5_date_to_iso("2014.07.23").unwrap(), "2014-07-23");
        assert_eq!(v5_date_to_iso("").unwrap(), "");
        assert!(v5_date_to_iso("23/07/2014").is_err());
    }

    #[test]
    fn iso_dates_are_checked() {
        assert_eq!(checked_iso_date("2014-07-23").unwrap(), "2014-07-23");
        assert!(checked_iso_date("2014.07.23").is_err());
    }

    #[test]
    fn us_dates_become_iso_8601() {
        assert_eq!(us_date_to_iso("8/6/2026").unwrap(), "2026-08-06");
        assert_eq!(us_date_to_iso("11/16/2026").unwrap(), "2026-11-16");
        assert_eq!(us_date_to_iso("").unwrap(), "");
        assert!(us_date_to_iso("2026-11-16").is_err());
    }

    #[test]
    fn unix_seconds_become_rfc_3339_utc() {
        assert_eq!(
            unix_seconds_to_iso("1790812799").unwrap(),
            "2026-09-30T23:59:59Z"
        );
        assert!(unix_seconds_to_iso("soon").is_err());
    }

    #[test]
    fn booleans_are_checked() {
        assert!(parse_boolean("true").unwrap());
        assert!(!parse_boolean("false").unwrap());
        assert!(parse_boolean("").is_err());
        assert!(parse_boolean("yes").is_err());
    }

    #[test]
    fn lists_are_trimmed_sorted_and_deduplicated() {
        assert_eq!(
            normalise_list("Server Authentication; Code Signing;;Code Signing"),
            "Code Signing;Server Authentication"
        );
        assert_eq!(normalise_list(""), "");
    }
}
