//! Pure-Rust UTC ISO-8601 timestamp parsing, formatting, and SLA deadline arithmetic.
//! Zero external crates.

use std::time::{SystemTime, UNIX_EPOCH};

/// Formats a Unix epoch timestamp (seconds) as strict RFC 3339 / ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_iso8601_utc(epoch_secs: i64) -> String {
    let secs_per_day = 86_400i64;
    let days = epoch_secs.div_euclid(secs_per_day);
    let sec_of_day = epoch_secs.rem_euclid(secs_per_day);

    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;
    let second = sec_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, minute, second
    )
}

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, optional fractional seconds, or `YYYY-MM-DD`)
/// into Unix epoch seconds.
pub fn parse_iso8601_utc(input: &str) -> Result<i64, String> {
    let s = input.trim();
    if s.len() < 10 {
        return Err(format!("Invalid ISO-8601 timestamp: '{}'", input));
    }

    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(format!("Invalid ISO-8601 date separator in '{}'", input));
    }

    let year: i64 = s[0..4]
        .parse()
        .map_err(|_| format!("Invalid year in '{}'", input))?;
    let month: u32 = s[5..7]
        .parse()
        .map_err(|_| format!("Invalid month in '{}'", input))?;
    let day: u32 = s[8..10]
        .parse()
        .map_err(|_| format!("Invalid day in '{}'", input))?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(format!("Out-of-range calendar date in '{}'", input));
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return Err(format!("Day {} exceeds month length in '{}'", day, input));
    }

    let (hour, minute, second, offset_secs) = if s.len() == 10 {
        (0u32, 0u32, 0u32, 0i64)
    } else {
        if !(bytes[10] == b'T' || bytes[10] == b't' || bytes[10] == b' ') {
            return Err(format!("Expected 'T' separator in '{}'", input));
        }
        if s.len() < 19 || bytes[13] != b':' || bytes[16] != b':' {
            return Err(format!("Invalid time format in '{}'", input));
        }
        let hour: u32 = s[11..13]
            .parse()
            .map_err(|_| format!("Invalid hour in '{}'", input))?;
        let minute: u32 = s[14..16]
            .parse()
            .map_err(|_| format!("Invalid minute in '{}'", input))?;
        let second: u32 = s[17..19]
            .parse()
            .map_err(|_| format!("Invalid second in '{}'", input))?;
        if hour > 23 || minute > 59 || second > 59 {
            return Err(format!("Out-of-range time component in '{}'", input));
        }

        let mut rest = &s[19..];
        if rest.starts_with('.') {
            let frac_len = rest[1..]
                .bytes()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if frac_len == 0 {
                return Err(format!("Invalid fractional seconds in '{}'", input));
            }
            rest = &rest[1 + frac_len..];
        }

        let tz_offset = if rest.is_empty() || rest == "Z" || rest == "z" {
            0i64
        } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() == 6 && &rest[3..4] == ":" {
            let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
            let tzh: i64 = rest[1..3]
                .parse()
                .map_err(|_| format!("Invalid tz hour in '{}'", input))?;
            let tzm: i64 = rest[4..6]
                .parse()
                .map_err(|_| format!("Invalid tz minute in '{}'", input))?;
            if tzh > 23 || tzm > 59 {
                return Err(format!("Out-of-range tz offset in '{}'", input));
            }
            sign * (tzh * 3600 + tzm * 60)
        } else {
            return Err(format!("Unsupported timezone suffix '{}' in '{}'", rest, input));
        };

        (hour, minute, second, tz_offset)
    };

    let days = days_from_civil(year, month as i64, day as i64);
    let secs = days * 86_400 + (hour as i64) * 3600 + (minute as i64) * 60 + (second as i64) - offset_secs;
    Ok(secs)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(y) { 29 } else { 28 },
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

pub fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_iso8601_utc() -> String {
    format_iso8601_utc(now_epoch_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_cra_effective_date() {
        let ts = "2026-09-11T00:00:00Z";
        let epoch = parse_iso8601_utc(ts).unwrap();
        assert_eq!(format_iso8601_utc(epoch), ts);
        assert_eq!(format_iso8601_utc(epoch + 24 * 3600), "2026-09-12T00:00:00Z");
        assert_eq!(format_iso8601_utc(epoch + 72 * 3600), "2026-09-14T00:00:00Z");
        assert_eq!(format_iso8601_utc(epoch + 14 * 86_400), "2026-09-25T00:00:00Z");
    }

    #[test]
    fn rejects_invalid_dates() {
        assert!(parse_iso8601_utc("2026-02-30T00:00:00Z").is_err());
        assert!(parse_iso8601_utc("not-a-date").is_err());
    }
}
