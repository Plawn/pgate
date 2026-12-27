//! Dates and times of the binary format, counted from 2000-01-01, written
//! in ISO 8601.

const MICROS_PER_DAY: i64 = 86_400_000_000;
/// Days from 1970-01-01 to 2000-01-01.
const EPOCH_2000: i64 = 10_957;

/// `date`: days since 2000-01-01.
pub fn date(days: i32) -> String {
    match days {
        i32::MAX => "infinity".into(),
        i32::MIN => "-infinity".into(),
        days => civil(i64::from(days)),
    }
}

/// `timestamp`, and `timestamptz` (`utc`), which is sent in UTC.
pub fn timestamp(micros: i64, utc: bool) -> String {
    match micros {
        i64::MAX => "infinity".into(),
        i64::MIN => "-infinity".into(),
        micros => {
            let days = micros.div_euclid(MICROS_PER_DAY);
            let time = clock(micros.rem_euclid(MICROS_PER_DAY));
            let zone = if utc { "Z" } else { "" };
            format!("{}T{time}{zone}", civil(days))
        }
    }
}

/// `time`: microseconds since midnight.
pub fn time_of_day(micros: i64) -> String {
    clock(micros)
}

/// `timetz`: the time, and the offset in seconds west of UTC.
pub fn time_with_zone(micros: i64, west: i32) -> String {
    let east = -i64::from(west);
    let sign = if east < 0 { '-' } else { '+' };
    let east = east.abs();
    let (hours, minutes, seconds) = (east / 3600, east % 3600 / 60, east % 60);
    let mut zone = format!("{sign}{hours:02}:{minutes:02}");
    if seconds != 0 {
        zone.push_str(&format!(":{seconds:02}"));
    }
    format!("{}{zone}", clock(micros))
}

/// `interval`, the way PostgreSQL writes it: `1 year 2 mons 3 days 04:05:06`.
pub fn interval(months: i32, days: i32, micros: i64) -> String {
    let mut parts = Vec::new();
    let plural = |count: i64, unit: &str| {
        let s = if count.abs() == 1 { "" } else { "s" };
        format!("{count} {unit}{s}")
    };
    let (years, months) = (i64::from(months / 12), i64::from(months % 12));
    if years != 0 {
        parts.push(plural(years, "year"));
    }
    if months != 0 {
        parts.push(plural(months, "mon"));
    }
    if days != 0 {
        parts.push(plural(i64::from(days), "day"));
    }
    if micros != 0 || parts.is_empty() {
        let sign = if micros < 0 { "-" } else { "" };
        let micros = micros.unsigned_abs();
        let hours = micros / 3_600_000_000;
        let rest = clock((micros % 3_600_000_000) as i64);
        // `clock` writes `00:MM:SS`: put the real hours in front.
        parts.push(format!("{sign}{hours:02}{}", &rest[2..]));
    }
    parts.join(" ")
}

/// `HH:MM:SS`, and the fraction when there is one.
fn clock(micros: i64) -> String {
    let seconds = micros / 1_000_000;
    let fraction = micros % 1_000_000;
    let (hours, minutes, seconds) = (seconds / 3600, seconds % 3600 / 60, seconds % 60);
    let mut text = format!("{hours:02}:{minutes:02}:{seconds:02}");
    if fraction != 0 {
        let digits = format!("{fraction:06}");
        text.push('.');
        text.push_str(digits.trim_end_matches('0'));
    }
    text
}

/// The date `days` after 2000-01-01, in the proleptic Gregorian calendar
/// (H. Hinnant's `civil_from_days`).
fn civil(days: i64) -> String {
    let z = days + EPOCH_2000 + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}
