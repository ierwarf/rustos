//! Pure Gregorian civil-date and FAT32 timestamp conversion (`libs/storage-fat`).
//!
//! - **Owner:** `fs_volume` calls these helpers to translate between FAT32
//!   `Date`/`DateTime` values (`1980-01-01` ..= `2107-12-31`) and POSIX epoch
//!   seconds.
//! - **Boundary:** `core` only, 32-bit calendar arithmetic over the full
//!   `1970..=2107` / FAT32 `1980..=2107` range so CBMC proves totality, exact
//!   bijection, monotonicity, and out-of-range clamping in a few seconds
//!   (`formal/ring-proofs.d/w3_svc_civil_date.tsv`).

pub const FAT_MIN_YEAR: u16 = 1980;
pub const FAT_MAX_YEAR: u16 = 2107;
/// Days since 1970-01-01 for 1980-01-01.
pub const FAT_MIN_DAYS: i32 = 3_652;
/// Days since 1970-01-01 for 2107-12-31.
pub const FAT_MAX_DAYS: i32 = 50_402;
pub const SECS_PER_DAY: i64 = 86_400;
pub const FAT_MIN_SECS: i64 = (FAT_MIN_DAYS as i64) * SECS_PER_DAY;
/// Exclusive upper bound: 2108-01-01 00:00:00 UTC.
pub const FAT_MAX_EXCLUSIVE_SECS: i64 = ((FAT_MAX_DAYS + 1) as i64) * SECS_PER_DAY;

const _: () = assert!(days_from_civil(1970, 1, 1) == 0);
const _: () = assert!(days_from_civil(1980, 1, 1) == FAT_MIN_DAYS);
const _: () = assert!(days_from_civil(2107, 12, 31) == FAT_MAX_DAYS);
const _: () = assert!((FAT_MAX_EXCLUSIVE_SECS - FAT_MIN_SECS) <= u32::MAX as i64);

/// Number of days in `(year, month)` for `month in 1..=12`, or 0 for an
/// invalid month.
pub const fn days_in_month(year: u16, month: u16) -> u16 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    }
}

/// Whether `(year, month, day)` is a valid FAT32 calendar date (`1980..=2107`).
pub const fn is_valid_fat_date(year: u16, month: u16, day: u16) -> bool {
    year >= FAT_MIN_YEAR
        && year <= FAT_MAX_YEAR
        && month >= 1
        && month <= 12
        && day >= 1
        && day <= days_in_month(year, month)
}

/// Howard Hinnant's civil-to-days conversion (days since 1970-01-01).
/// Exact in `i32`/`u32` across the full FAT32 and POSIX 1970..=2107 range.
pub const fn days_from_civil(y: i32, m: u32, d: u32) -> i32 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i32 - 719_468
}

/// Howard Hinnant's days-to-civil inverse (`(year, month, day)`).
pub const fn civil_from_days(z: i32) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i32 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

/// Converts a FAT32 `(year, month, day)` to UTC epoch seconds, or `0` when
/// the date is unset or out of range (valid FAT32 dates are always `>= 1980`).
pub const fn fat_date_to_epoch_secs(year: u16, month: u16, day: u16) -> i64 {
    if !is_valid_fat_date(year, month, day) {
        return 0;
    }
    let days = days_from_civil(year as i32, month as u32, day as u32);
    (days as i64) * SECS_PER_DAY
}

/// Converts a FAT32 date + time of day to `(epoch_secs, nanos)`, returning
/// `(0, 0)` when the date itself is invalid.
pub const fn fat_datetime_to_epoch(
    year: u16,
    month: u16,
    day: u16,
    hour: u16,
    min: u16,
    sec: u16,
    millis: u16,
) -> (i64, u32) {
    let base = fat_date_to_epoch_secs(year, month, day);
    if base == 0 {
        return (0, 0);
    }
    let hour = if hour > 23 { 23 } else { hour } as i64;
    let min = if min > 59 { 59 } else { min } as i64;
    let sec = if sec > 59 { 59 } else { sec } as i64;
    let millis = if millis > 999 { 999 } else { millis } as u32;
    (base + hour * 3_600 + min * 60 + sec, millis * 1_000_000)
}

/// Converts sub-second nanoseconds to FAT32 milliseconds clamped to `0..=999`.
pub const fn nanos_to_fat_millis(nanos: u32) -> u16 {
    // 1_000_000 = 64 * 15_625.
    let raw_millis = (nanos >> 6) / 15_625;
    if raw_millis > 999 { 999 } else { raw_millis as u16 }
}

/// Splits a time-of-day remainder `rem < 86_400` into `(hour, min, sec)`.
pub const fn split_time_of_day(rem: u32) -> (u16, u16, u16) {
    let hour = ((rem >> 4) / 225) as u16;
    let rem_hour = rem - (hour as u32) * 3_600;
    let min = ((rem_hour >> 2) / 15) as u16;
    let sec = (rem_hour - (min as u32) * 60) as u16;
    (hour, min, sec)
}

/// Clamps any UTC `(secs, nanos)` timestamp into the FAT32 representable
/// range and splits it into `(days_since_1970, (hour, min, sec, millis))`.
pub const fn split_fat_epoch_secs(secs: i64, nanos: u32) -> (i32, (u16, u16, u16, u16)) {
    let (days, rem) = split_fat_epoch_days(secs);
    let (hour, min, sec) = split_time_of_day(rem);
    let millis = if secs < FAT_MIN_SECS || secs >= FAT_MAX_EXCLUSIVE_SECS {
        0
    } else {
        nanos_to_fat_millis(nanos)
    };
    (days, (hour, min, sec, millis))
}

/// Clamps any UTC `secs` timestamp to the FAT32 day range and returns
/// `(days_since_1970, seconds_in_day)`.
pub const fn split_fat_epoch_days(secs: i64) -> (i32, u32) {
    if secs < FAT_MIN_SECS {
        return (FAT_MIN_DAYS, 0);
    }
    if secs >= FAT_MAX_EXCLUSIVE_SECS {
        return (FAT_MAX_DAYS, 86_398);
    }
    let offset_secs = (secs - FAT_MIN_SECS) as u32;
    let day_offset = (offset_secs >> 7) / 675;
    (FAT_MIN_DAYS + day_offset as i32, offset_secs - day_offset * 86_400)
}

/// Converts any UTC epoch second timestamp to a representable FAT32
/// `(year, month, day)`, saturating out-of-range values to `1980-01-01` or
/// `2107-12-31`.
pub const fn epoch_secs_to_fat_date(secs: i64) -> (u16, u16, u16) {
    let (days, _) = split_fat_epoch_secs(secs, 0);
    let (y, m, d) = civil_from_days(days);
    (y as u16, m as u16, d as u16)
}

/// Converts any UTC `(secs, nanos)` timestamp to a representable FAT32
/// `((year, month, day), (hour, min, sec, millis))`, saturating out-of-range
/// timestamps to `1980-01-01 00:00:00.000` or `2107-12-31 23:59:58.000`.
pub const fn epoch_to_fat_datetime(secs: i64, nanos: u32) -> ((u16, u16, u16), (u16, u16, u16, u16)) {
    let (days, time) = split_fat_epoch_secs(secs, nanos);
    let (y, m, d) = civil_from_days(days);
    ((y as u16, m as u16, d as u16), time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leap_year_and_boundary_round_trips_are_exact() {
        for &(y, m, d) in &[
            (1970, 1, 1),
            (1980, 1, 1),
            (1980, 2, 29),
            (2000, 2, 29),
            (2000, 3, 1),
            (2099, 12, 31),
            (2100, 2, 28),
            (2100, 3, 1),
            (2104, 2, 29),
            (2107, 12, 31),
        ] {
            let days = days_from_civil(y, m, d);
            assert_eq!(civil_from_days(days), (y, m, d));
        }
        assert_eq!(fat_date_to_epoch_secs(2100, 2, 29), 0);
        assert_eq!(fat_date_to_epoch_secs(1979, 12, 31), 0);
        assert_eq!(fat_date_to_epoch_secs(2108, 1, 1), 0);
        assert_eq!(epoch_secs_to_fat_date(i64::MIN), (1980, 1, 1));
        assert_eq!(epoch_secs_to_fat_date(i64::MAX), (2107, 12, 31));
        assert_eq!(
            epoch_to_fat_datetime(FAT_MAX_EXCLUSIVE_SECS, 0),
            ((2107, 12, 31), (23, 59, 58, 0))
        );
    }
}
