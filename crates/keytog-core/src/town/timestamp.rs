//! Canonical Town timestamps.
//!
//! `createdAt` and `issuedAt` are UTC RFC 3339 with exactly millisecond
//! precision, for example `2026-11-03T12:00:00.000Z`. Parsing rejects a missing
//! fraction, other precision, and any offset other than the literal `Z`.

use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::town::TownError;

/// The frozen Town timestamp format.
const FORMAT: &[time::format_description::FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

/// Formats Unix seconds as canonical UTC RFC 3339 with milliseconds.
///
/// # Errors
///
/// Returns [`TownError::TimestampOutOfRange`] when the value is not a
/// representable `OffsetDateTime`.
///
/// # Examples
///
/// ```
/// use keytog_core::town::format_timestamp;
///
/// assert_eq!(
///     format_timestamp(1_700_000_000)?,
///     "2023-11-14T22:13:20.000Z"
/// );
/// # Ok::<(), keytog_core::town::TownError>(())
/// ```
pub fn format_timestamp(unix_seconds: u64) -> Result<String, TownError> {
    let seconds = i64::try_from(unix_seconds).map_err(|_| TownError::TimestampOutOfRange)?;
    let datetime =
        OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| TownError::TimestampOutOfRange)?;
    datetime
        .format(FORMAT)
        .map_err(|_| TownError::TimestampOutOfRange)
}

/// Parses a canonical Town timestamp and returns Unix seconds.
///
/// # Errors
///
/// Returns [`TownError::InvalidTimestamp`] unless the input is exactly
/// `YYYY-MM-DDTHH:MM:SS.sssZ` with three fractional digits.
///
/// # Examples
///
/// ```
/// use keytog_core::town::parse_timestamp;
///
/// assert_eq!(
///     parse_timestamp("2023-11-14T22:13:20.000Z")?,
///     1_700_000_000
/// );
/// # Ok::<(), keytog_core::town::TownError>(())
/// ```
pub fn parse_timestamp(text: &str) -> Result<i64, TownError> {
    let primitive =
        PrimitiveDateTime::parse(text, FORMAT).map_err(|_| TownError::InvalidTimestamp)?;
    Ok(primitive.assume_utc().unix_timestamp())
}

/// Parses a canonical Town timestamp and returns Unix nanoseconds.
///
/// Keep uses this where ordering within one second matters: the canonical wire
/// format is millisecond-precise, but [`parse_timestamp`] truncates to seconds.
pub(crate) fn parse_timestamp_nanos(text: &str) -> Result<i128, TownError> {
    let primitive =
        PrimitiveDateTime::parse(text, FORMAT).map_err(|_| TownError::InvalidTimestamp)?;
    Ok(primitive.assume_utc().unix_timestamp_nanos())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_exact_milliseconds() {
        assert_eq!(
            format_timestamp(1_700_000_000).expect("format"),
            "2023-11-14T22:13:20.000Z"
        );
    }

    #[test]
    fn parses_the_canonical_form() {
        assert_eq!(
            parse_timestamp("2023-11-14T22:13:20.000Z").expect("parse"),
            1_700_000_000
        );
    }

    #[test]
    fn rejects_non_canonical_forms() {
        for text in [
            "2023-11-14T22:13:20Z",
            "2023-11-14T22:13:20.00Z",
            "2023-11-14T22:13:20.0000Z",
            "2023-11-14T22:13:20.000+00:00",
            "2023-11-14T22:13:20.000",
            "2023-11-14 22:13:20.000Z",
            "2023-11-14T22:13:20.000z",
            "2023-11-14T22:13:20.000Z ",
        ] {
            assert!(
                matches!(parse_timestamp(text), Err(TownError::InvalidTimestamp)),
                "accepted {text}"
            );
        }
    }
}
