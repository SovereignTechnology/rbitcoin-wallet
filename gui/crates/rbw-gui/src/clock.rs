//! The program's clocks, and the calendar of the place where the user is.

use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use jiff::tz::TimeZone;
use rbw_gui_core::Now;
use rbw_gui_core::format::LocalTime;

/// When a clock was looked at for the first time.
static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// The time by both clocks.
pub(crate) fn now() -> Now {
    let unix_millis = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(since) => millis(since),
        Err(before) => -millis(before.duration()),
    };
    Now {
        unix_millis,
        millis: millis(START.elapsed()),
    }
}

fn millis(time: Duration) -> i64 {
    i64::try_from(time.as_millis()).unwrap_or(i64::MAX)
}

/// Unix time as the machine's own time zone has it.
pub(crate) fn local(seconds: i64) -> LocalTime {
    calendar(seconds, TimeZone::system())
}

/// A time that no calendar goes to is the first or the last one that it has.
fn calendar(seconds: i64, zone: TimeZone) -> LocalTime {
    let outside = if seconds < 0 {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    };
    let time = Timestamp::from_second(seconds).unwrap_or(outside);
    let time = time.to_zoned_datetime(zone);
    LocalTime {
        year: time.year().into(),
        month: time.month().unsigned_abs(),
        day: time.day().unsigned_abs(),
        weekday: time.weekday().to_monday_zero_offset().unsigned_abs(),
        hour: time.hour().unsigned_abs(),
        minute: time.minute().unsigned_abs(),
        second: time.second().unsigned_abs(),
    }
}

#[cfg(test)]
mod tests {
    use jiff::tz::offset;

    use super::*;

    #[test]
    fn a_moment_is_what_the_calendar_there_says() {
        let zone = |hours| TimeZone::fixed(offset(hours));
        assert_eq!(
            calendar(1_700_000_000, zone(0)).text(),
            "Tue Nov 14 22:13:20 2023"
        );
        assert_eq!(
            calendar(1_700_000_000, zone(3)).text(),
            "Wed Nov 15 01:13:20 2023"
        );
        assert_eq!(calendar(-1, zone(0)).text(), "Wed Dec 31 23:59:59 1969");
    }

    #[test]
    fn a_time_that_makes_no_sense_is_still_one() {
        assert_eq!(calendar(i64::MAX, TimeZone::UTC).year, 9999);
        assert_eq!(calendar(i64::MIN, TimeZone::UTC).year, -9999);
        // Whatever the machine's zone is.
        assert_eq!(local(i64::MAX).year, 9999);
    }

    #[test]
    fn the_clocks_go_on() {
        let before = now();
        // 2026, when this was written.
        assert!(before.unix() > 1_790_000_000);
        std::thread::sleep(Duration::from_millis(20));
        assert!(now().millis >= before.millis + 20);
    }
}
