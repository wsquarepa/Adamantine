use chrono::{DateTime, Datelike, Utc};

pub const TIME_COLUMN_WIDTH: usize = 16;

/// Formats a UTC timestamp for the interactive backup list.
///
/// - `< 14 days` from `now`: `"3h ago"`, `"2d ago"`, etc.
/// - Same calendar year as `now` but outside the relative bucket: `"Apr 03 14:32"`.
/// - Different year: `"2025-12-31 23:59"`.
///
/// Output is left-aligned and padded to [`TIME_COLUMN_WIDTH`] characters.
pub fn format_relative(now: DateTime<Utc>, then: DateTime<Utc>) -> String {
    let core = format_relative_core(now, then);
    format!("{core:<width$}", width = TIME_COLUMN_WIDTH)
}

fn format_relative_core(now: DateTime<Utc>, then: DateTime<Utc>) -> String {
    let delta = now.signed_duration_since(then);
    let secs = delta.num_seconds().max(0);
    if secs < 60 {
        return format!("{secs}s ago");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins}m ago");
    }
    let hours = mins / 60;
    if hours < 24 {
        return format!("{hours}h ago");
    }
    let days = hours / 24;
    if days < 14 {
        return format!("{days}d ago");
    }
    if then.year() == now.year() {
        return then.format("%b %d %H:%M").to_string();
    }
    then.format("%Y-%m-%d %H:%M").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
    }

    #[test]
    fn each_age_is_written_in_the_form_of_its_bucket() {
        let now = utc(2026, 4, 21, 12, 0, 0);
        for (then, expected) in [
            (utc(2026, 4, 21, 11, 59, 1), "59s ago"),
            (utc(2026, 4, 21, 11, 59, 0), "1m ago"),
            (utc(2026, 4, 21, 11, 1, 0), "59m ago"),
            (utc(2026, 4, 21, 11, 0, 0), "1h ago"),
            (utc(2026, 4, 20, 13, 0, 0), "23h ago"),
            (utc(2026, 4, 20, 12, 0, 0), "1d ago"),
            (utc(2026, 4, 8, 12, 0, 0), "13d ago"),
            (utc(2026, 4, 7, 12, 0, 0), "Apr 07 12:00"),
            (utc(2026, 4, 3, 14, 32, 0), "Apr 03 14:32"),
            (utc(2026, 4, 3, 9, 18, 0), "Apr 03 09:18"),
            (utc(2025, 12, 31, 23, 59, 0), "2025-12-31 23:59"),
        ] {
            assert_eq!(format_relative_core(now, then), expected);
        }
    }

    #[test]
    fn output_is_padded_to_column_width() {
        let now = utc(2026, 4, 21, 12, 0, 0);
        let short = format_relative(now, utc(2026, 4, 21, 11, 0, 0));
        let long = format_relative(now, utc(2025, 1, 1, 0, 0, 0));
        assert_eq!(short.len(), TIME_COLUMN_WIDTH);
        assert_eq!(long.len(), TIME_COLUMN_WIDTH);
    }
}
