//! Kani harnesses over `libs/storage-fat/src/civil_date.rs`.

use crate::kani_src::w3_svc_civil_date::{
    civil_from_days, days_from_civil, days_in_month, fat_date_to_epoch_secs,
    fat_datetime_to_epoch, is_valid_fat_date, nanos_to_fat_millis, split_fat_epoch_days,
    split_time_of_day, FAT_MAX_DAYS, FAT_MAX_EXCLUSIVE_SECS, FAT_MAX_YEAR, FAT_MIN_DAYS,
    FAT_MIN_SECS, SECS_PER_DAY,
};

#[kani::proof]
fn w3_svc_civil_date_from_civil_roundtrips_1970_to_2107() {
    let year: u16 = kani::any();
    let month: u16 = kani::any();
    let day: u16 = kani::any();
    kani::assume((1970..=FAT_MAX_YEAR).contains(&year));
    kani::assume((1..=12).contains(&month));
    let dim = days_in_month(year, month);
    kani::assume(day >= 1 && day <= dim);

    let z = days_from_civil(year as i32, month as u32, day as u32);
    assert!(z >= 0 && z <= FAT_MAX_DAYS);
    let (y2, m2, d2) = civil_from_days(z);
    assert!(y2 == year as i32 && m2 == month as u32 && d2 == day as u32);

    // Consecutive calendar days map to consecutive day numbers.
    if day < dim {
        assert!(days_from_civil(year as i32, month as u32, (day + 1) as u32) == z + 1);
    }
    kani::cover!(year == 2000 && month == 2 && day == 29);
    kani::cover!(year == 2100 && month == 2 && day == 28);
    kani::cover!(year == 2107 && month == 12 && day == 31);
}

#[kani::proof]
fn w3_svc_civil_date_from_days_roundtrips_1970_to_2107() {
    let z: i32 = kani::any();
    kani::assume((0..=FAT_MAX_DAYS).contains(&z));

    let (y, m, d) = civil_from_days(z);
    assert!((1970..=FAT_MAX_YEAR as i32).contains(&y));
    assert!((1..=12).contains(&m));
    let dim = days_in_month(y as u16, m as u16);
    assert!(d >= 1 && d <= dim as u32);
    assert!(days_from_civil(y, m, d) == z);

    kani::cover!(z == 0);
    kani::cover!(z == FAT_MIN_DAYS);
    kani::cover!(z == FAT_MAX_DAYS);
}

#[kani::proof]
fn w3_svc_civil_date_fat_date_forward_validation() {
    let year: u16 = kani::any();
    let month: u16 = kani::any();
    let day: u16 = kani::any();
    let hour: u16 = kani::any();
    let min: u16 = kani::any();
    let sec: u16 = kani::any();
    let millis: u16 = kani::any();
    let (dt_secs, dt_nanos) = fat_datetime_to_epoch(year, month, day, hour, min, sec, millis);
    if is_valid_fat_date(year, month, day) {
        kani::cover!(year == 2000 && month == 2 && day == 29);
        kani::cover!(hour > 23 && min > 59 && sec > 59 && millis > 999);
        assert!(dt_secs >= FAT_MIN_SECS && dt_secs < FAT_MAX_EXCLUSIVE_SECS);
        let ch = if hour > 23 { 23 } else { hour };
        let cm = if min > 59 { 59 } else { min };
        let cs = if sec > 59 { 59 } else { sec };
        let cms = if millis > 999 { 999 } else { millis };
        let day_secs = dt_secs - i64::from(ch) * 3_600 - i64::from(cm) * 60 - i64::from(cs);
        assert!(day_secs >= FAT_MIN_SECS && day_secs < FAT_MAX_EXCLUSIVE_SECS);
        assert!(dt_nanos == u32::from(cms) * 1_000_000);
        assert!(dt_nanos < 1_000_000_000);
    } else {
        kani::cover!(year == 2100 && month == 2 && day == 29);
        kani::cover!(year == 0 && month == 0 && day == 0);
        assert!(fat_date_to_epoch_secs(year, month, day) == 0);
        assert!((dt_secs, dt_nanos) == (0, 0));
    }

    let raw_nanos: u32 = kani::any();
    let dmillis = nanos_to_fat_millis(raw_nanos);
    assert!(dmillis <= 999);
    let ms_lo = u32::from(dmillis) * 1_000_000;
    assert!(ms_lo <= raw_nanos);
    assert!(dmillis == 999 || raw_nanos - ms_lo < 1_000_000);
    kani::cover!(raw_nanos >= 1_000_000_000);

    let rem: u32 = kani::any();
    kani::assume(rem < SECS_PER_DAY as u32);
    let (dh, dmin, dsec) = split_time_of_day(rem);
    assert!(dh <= 23 && dmin <= 59 && dsec <= 59);
    assert!(u32::from(dh) * 3_600 + u32::from(dmin) * 60 + u32::from(dsec) == rem);
    kani::cover!(dh == 23 && dmin == 59 && dsec == 59);
}

#[kani::proof]
fn w3_svc_civil_date_fat_epoch_clamp_and_split() {
    let raw_secs: i64 = kani::any();
    let (days, rem) = split_fat_epoch_days(raw_secs);
    assert!(days >= FAT_MIN_DAYS && days <= FAT_MAX_DAYS);
    assert!(rem < SECS_PER_DAY as u32);
    if raw_secs < FAT_MIN_SECS {
        kani::cover!(raw_secs == i64::MIN);
        assert!(days == FAT_MIN_DAYS && rem == 0);
    } else if raw_secs >= FAT_MAX_EXCLUSIVE_SECS {
        kani::cover!(raw_secs == i64::MAX);
        assert!(days == FAT_MAX_DAYS && rem == 86_398);
    } else {
        kani::cover!(rem == 86_399);
        let offset = (raw_secs - FAT_MIN_SECS) as u32;
        assert!(((days - FAT_MIN_DAYS) as u32) * (SECS_PER_DAY as u32) + rem == offset);
    }
}
