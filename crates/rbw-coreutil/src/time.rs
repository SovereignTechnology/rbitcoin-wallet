//! Dates: Core's `FormatISO8601DateTime` and `FormatRFC1123DateTime`.
//!
//! Core gets the civil date from `std::chrono::year_month_day`. The arithmetic below is the one libstdc++
//! uses for it (GCC's `<chrono>`, `year_month_day::_S_from_days`), with the same 32-bit unsigned wrap-around
//! and the same 16-bit year, so that this port prints what Core built with GCC prints for every `int64_t`,
//! also outside the years -32768 to 32767 where the C++ standard leaves the result unspecified. A Core
//! built with another standard library need not agree outside those years.

/// `weekdays` in `core:src/util/time.cpp:27`: 1970-01-01 was a Thursday.
const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

/// `months` in `core:src/util/time.cpp:28`.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The first second `FormatRFC1123DateTime` formats: 0000-01-01T00:00:00Z.
const RFC1123_MIN: i64 = -62_167_219_200;

/// The last second `FormatRFC1123DateTime` formats: 9999-12-31T23:59:59Z.
const RFC1123_MAX: i64 = 253_402_300_799;

/// Seconds in a day: `std::chrono::days` is a count of 86400 seconds.
const SECONDS_PER_DAY: i64 = 86_400;

/// A `std::chrono::year_month_day`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Civil {
    /// `std::chrono::year` stores a `short`.
    year: i16,
    /// 1 to 12.
    month: u32,
    /// 1 to 31.
    day: u32,
}

/// The proleptic Gregorian date of the day `days` after 1970-01-01.
///
/// A transliteration of libstdc++'s `year_month_day::_S_from_days` (the Neri-Schneider algorithm), variable
/// for variable. The date is exact while the day count stays within the 32-bit arithmetic, which is
/// 1 March -1468000 to 5 June 1471805; the year is then narrowed to 16 bits as `std::chrono::year` narrows
/// it, so it is the true year only from -32768 to 32767. Month and day are in range for every input.
fn civil_from_days(days: i64) -> Civil {
    const Z2: u32 = 0_u32.wrapping_sub(1_468_000);
    const R2_E3: u32 = 536_895_458;

    // static_cast<uint32_t>(__dp.count()): libstdc++ counts days in an int64_t and truncates here.
    let r0 = (days as u32).wrapping_add(R2_E3);

    let n1 = r0.wrapping_mul(4).wrapping_add(3);
    let q1 = n1 / 146_097;
    let r1 = n1 % 146_097 / 4;

    // r1 < 36525, so n2 < 146103 and u2 < 2^39.
    let n2 = 4 * r1 + 3;
    let u2 = 2_939_745_u64 * u64::from(n2);
    let q2 = (u2 >> 32) as u32;
    // The low 32 bits of u2: r2 <= 365.
    let r2 = (u2 as u32) / 2_939_745 / 4;

    // 197913 <= n3 <= 979378, so 3 <= q3 <= 14 and r3 <= 30.
    let n3 = 2141 * r2 + 197_913;
    let q3 = n3 >> 16;
    let r3 = (n3 & 0xffff) / 2141;

    // q1 <= 29398 and q2 <= 99.
    let y0 = 100 * q1 + q2;
    let m0 = q3;
    let d0 = r3;

    // January and February belong to the next year. With r2 >= 306, n3 >= 853059 and so m0 >= 13.
    let j = r2 >= 306;
    let y1 = y0 + u32::from(j);
    let m1 = if j { m0.saturating_sub(12) } else { m0 };
    let d1 = d0 + 1;

    Civil {
        // chrono::year{static_cast<int>(__y1 + __z2)}, and year's constructor casts the int to short.
        year: (y1.wrapping_add(Z2) as i32) as i16,
        month: m1,
        day: d1,
    }
}

/// `std::chrono::floor<std::chrono::days>(secs)` and `secs - days`: the day number and the second of the day,
/// 0 to 86399.
const fn split_days(unix_seconds: i64) -> (i64, i64) {
    (
        unix_seconds.div_euclid(SECONDS_PER_DAY),
        unix_seconds.rem_euclid(SECONDS_PER_DAY),
    )
}

/// `2011-09-30T23:36:17Z`: the UTC date and time of `unix_seconds`.
///
/// Port of `FormatISO8601DateTime` (`core:src/util/time.cpp:90`). Core has no range check here, and neither
/// has this. The year is printed with at least four characters (`%04i`), so years below 1000 are zero
/// padded, year -1 is `-001` and year 10000 is `10000`. Past year 32767 the year wraps around as a 16-bit
/// number, as it does in Core built with libstdc++: the second after `32767-12-31T23:59:59Z` is
/// `-32768-01-01T00:00:00Z`. More than about 1.47 million years from 1970 the date is noise, the same noise
/// as Core's.
pub fn format_iso8601_date_time(unix_seconds: i64) -> String {
    let (days, second_of_day) = split_days(unix_seconds);
    let ymd = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        ymd.year,
        ymd.month,
        ymd.day,
        second_of_day / 3600,
        second_of_day % 3600 / 60,
        second_of_day % 60,
    )
}

/// `Mon, 27 Jul 2009 12:28:53 GMT`: the HTTP date of `unix_seconds`.
///
/// Port of `FormatRFC1123DateTime` (`core:src/util/time.cpp:131`). Outside the years 0 to 9999, which is
/// `-62167219200..=253402300799`, Core returns the empty string, and so does this.
pub fn format_rfc1123_date_time(unix_seconds: i64) -> String {
    if !(RFC1123_MIN..=RFC1123_MAX).contains(&unix_seconds) {
        // 4-digit year, so only support years 0 to 9999
        return String::new();
    }
    let (days, second_of_day) = split_days(unix_seconds);
    let ymd = civil_from_days(days);
    // Core takes `days % 7`, in the range [-6, 6], and adds 7 if it is negative.
    let weekday = usize::try_from(days.rem_euclid(7))
        .ok()
        .and_then(|w| WEEKDAYS.get(w));
    let month = usize::try_from(ymd.month)
        .ok()
        .and_then(|m| MONTHS.get(m.wrapping_sub(1)));
    let (Some(weekday), Some(month)) = (weekday, month) else {
        // Not reachable: the weekday index is 0 to 6 and civil_from_days gives months 1 to 12.
        return String::new();
    };
    format!(
        "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        ymd.day,
        ymd.year,
        second_of_day / 3600,
        second_of_day % 3600 / 60,
        second_of_day % 60,
    )
}

#[cfg(test)]
mod tests {
    use super::{Civil, civil_from_days, split_days};

    const fn is_leap(year: i32) -> bool {
        (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
    }

    const fn days_in_month(year: i32, month: u32) -> u32 {
        match month {
            4 | 6 | 9 | 11 => 30,
            2 if is_leap(year) => 29,
            2 => 28,
            _ => 31,
        }
    }

    fn check(days: i64, year: i32, month: u32, day: u32) {
        let expected = Civil {
            year: i16::try_from(year).unwrap(),
            month,
            day,
        };
        assert_eq!(civil_from_days(days), expected, "day {days}");
    }

    /// Walks a calendar one day at a time over every year a `std::chrono::year` can hold and compares each
    /// day with the closed-form arithmetic.
    #[test]
    fn civil_from_days_equals_a_walked_calendar() {
        // Forward from 1970-01-01 to 32767-12-31.
        let (mut days, mut year, mut month, mut day) = (0_i64, 1970_i32, 1_u32, 1_u32);
        loop {
            check(days, year, month, day);
            if (year, month, day) == (32767, 12, 31) {
                break;
            }
            days += 1;
            day += 1;
            if day > days_in_month(year, month) {
                day = 1;
                month += 1;
                if month > 12 {
                    month = 1;
                    year += 1;
                }
            }
        }
        assert_eq!(days, 11_248_737);

        // Backward from 1970-01-01 to -32768-01-01.
        let (mut days, mut year, mut month, mut day) = (0_i64, 1970_i32, 1_u32, 1_u32);
        loop {
            check(days, year, month, day);
            if (year, month, day) == (-32768, 1, 1) {
                break;
            }
            days -= 1;
            if day > 1 {
                day -= 1;
            } else {
                if month > 1 {
                    month -= 1;
                } else {
                    month = 12;
                    year -= 1;
                }
                day = days_in_month(year, month);
            }
        }
        assert_eq!(days, -12_687_794);
    }

    #[test]
    fn split_days_floors() {
        assert_eq!(split_days(0), (0, 0));
        assert_eq!(split_days(86_399), (0, 86_399));
        assert_eq!(split_days(86_400), (1, 0));
        assert_eq!(split_days(-1), (-1, 86_399));
        assert_eq!(split_days(-86_400), (-1, 0));
        assert_eq!(split_days(-86_401), (-2, 86_399));
        assert_eq!(split_days(i64::MAX), (106_751_991_167_300, 55_807));
        assert_eq!(split_days(i64::MIN), (-106_751_991_167_301, 30_592));
    }
}
