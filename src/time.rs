//! RFC 3339 date-times as Drive uses them for `modifiedTime` and
//! `createdTime` ("RFC 3339 date-time", Files reference), converted to and
//! from milliseconds since the Unix epoch. The day arithmetic is Howard
//! Hinnant's `days_from_civil` and `civil_from_days`.
//!
//! A copy of drivesync's `crates/drive-api/src/time.rs` (drivesync commit
//! ad59b87); a change to either belongs in both.

/// Milliseconds since the epoch, from "YYYY-MM-DDThh:mm:ss[.fraction]"
/// followed by "Z" or "+hh:mm"/"-hh:mm". Fractions beyond milliseconds are
/// cut. `None` when the text is not in that form.
pub fn parse_ms(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = text.get(range)?;
        part.bytes().all(|b| b.is_ascii_digit()).then(|| part.parse().ok())?
    };
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut at = 19;
    let mut millis = 0;
    if bytes.get(at) == Some(&b'.') {
        let start = at + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end == start {
            return None;
        }
        let fraction = &text[start..end.min(start + 3)];
        millis = fraction.parse::<i64>().ok()? * 10_i64.pow(3 - fraction.len() as u32);
        at = end;
    }
    let offset_minutes = match bytes.get(at)? {
        b'Z' | b'z' if at + 1 == bytes.len() => 0,
        sign @ (b'+' | b'-') if at + 6 == bytes.len() && bytes[at + 3] == b':' => {
            let minutes = digits(at + 1..at + 3)? * 60 + digits(at + 4..at + 6)?;
            if *sign == b'+' { minutes } else { -minutes }
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - offset_minutes * 60;
    Some(seconds * 1_000 + millis)
}

/// "YYYY-MM-DDThh:mm:ss.sssZ" for milliseconds since the epoch.
pub fn format_ms(ms: i64) -> String {
    let seconds = ms.div_euclid(1_000);
    let millis = ms.rem_euclid(1_000);
    let days = seconds.div_euclid(86_400);
    let in_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        in_day / 3_600,
        in_day % 3_600 / 60,
        in_day % 60
    )
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values from GNU date: `date -u -d TEXT +%s%3N`.
    const VECTORS: [(&str, i64); 6] = [
        ("2026-12-03T04:01:21.528Z", 1_796_270_481_528),
        ("1970-01-01T00:00:00Z", 0),
        ("1969-12-31T23:59:59.999Z", -1),
        ("2000-02-29T12:00:00.5Z", 951_825_600_500),
        ("2024-07-15T10:00:00+02:00", 1_721_030_400_000),
        ("1600-03-01T00:00:00Z", -11_670_912_000_000),
    ];

    #[test]
    fn parses_like_gnu_date() {
        for (text, ms) in VECTORS {
            assert_eq!(parse_ms(text), Some(ms), "{text}");
        }
        assert_eq!(parse_ms("2026-12-03T04:01:21.528999Z"), Some(1_796_270_481_528), "sub-millisecond digits are cut");
    }

    #[test]
    fn formats_and_round_trips() {
        assert_eq!(format_ms(1_796_270_481_528), "2026-12-03T04:01:21.528Z");
        assert_eq!(format_ms(-1), "1969-12-31T23:59:59.999Z");
        for (_, ms) in VECTORS {
            assert_eq!(parse_ms(&format_ms(ms)), Some(ms));
        }
    }

    #[test]
    fn rejects_other_shapes() {
        for bad in ["", "2026-12-03", "2026-12-03 04:01:21Z", "2026-13-03T04:01:21Z", "2026-12-03T04:01:21", "2026-12-03T04:01:21.Z", "2026-12-03T04:01:21+0200"] {
            assert_eq!(parse_ms(bad), None, "{bad}");
        }
    }
}
