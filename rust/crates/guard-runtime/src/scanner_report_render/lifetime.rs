use chrono::{Datelike, NaiveDate, NaiveDateTime, TimeDelta, Timelike, Weekday};
use serde_json::{json, Value};
fn digits(s: &str) -> Option<u32> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}
fn take(s: &str, start: usize, n: usize) -> Option<u32> {
    digits(s.get(start..start + n)?)
}
fn date(s: &str) -> Option<(NaiveDate, usize)> {
    let y = take(s, 0, 4)? as i32;
    if !(1..=9999).contains(&y) {
        return None;
    }
    let bytes = s.as_bytes();
    let dashed = bytes.get(4) == Some(&b'-');
    let w = if dashed { 5 } else { 4 };
    if bytes.get(w) == Some(&b'W') {
        let week = take(s, w + 1, 2)?;
        let mut end = w + 3;
        let mut day = 1;
        if dashed {
            if bytes.get(end) == Some(&b'-') {
                if end + 1 == bytes.len() {
                    return None;
                }
                // A further digit makes the dash the time separator rather
                // than a weekday separator (YYYY-Www-1200).
                if !bytes.get(end + 2).is_some_and(u8::is_ascii_digit) {
                    day = take(s, end + 1, 1)?;
                    end += 2;
                }
            }
        } else {
            // Compact week dates are ambiguous when the time separator is
            // numeric. Use the parity of the initial run of digits, as
            // CPython does, to distinguish a weekday from the separator.
            let mut run = end;
            while bytes.get(run).is_some_and(u8::is_ascii_digit) {
                run += 1;
            }
            let with_day = if run < end + 2 {
                run == end + 1
            } else {
                run % 2 != 0
            };
            if with_day {
                day = take(s, end, 1)?;
                end += 1;
            }
        }
        let weekday = match day {
            1 => Weekday::Mon,
            2 => Weekday::Tue,
            3 => Weekday::Wed,
            4 => Weekday::Thu,
            5 => Weekday::Fri,
            6 => Weekday::Sat,
            7 => Weekday::Sun,
            _ => return None,
        };
        let d = NaiveDate::from_isoywd_opt(y, week, weekday)?;
        if !(1..=9999).contains(&d.year()) {
            return None;
        }
        Some((d, end))
    } else {
        let (m, d, end) = if dashed {
            if bytes.get(7) != Some(&b'-') {
                return None;
            }
            (take(s, 5, 2)?, take(s, 8, 2)?, 10)
        } else {
            (take(s, 4, 2)?, take(s, 6, 2)?, 8)
        };
        Some((NaiveDate::from_ymd_opt(y, m, d)?, end))
    }
}
fn clock(s: &str, timezone_follows: bool) -> Option<(u32, u32, u32, u32)> {
    // CPython's ISO parser consumes 2-digit components in order. When a
    // timezone follows it also accepts a dangling final separator/digit,
    // and compact six-digit time may be followed directly by fractions.
    // Keep that historical parse boundary rather than inventing stricter
    // evidence timestamps (or accidentally extending an expiry).
    let bytes = s.as_bytes();
    let mut values = [0u32; 3];
    let mut index = 0usize;
    let mut colon = false;
    for (component, slot) in values.iter_mut().enumerate() {
        *slot = take(s, index, 2)?;
        index += 2;
        let Some(&next) = bytes.get(index) else {
            return Some((values[0], values[1], values[2], 0));
        };
        index += 1;
        if component == 0 {
            colon = next == b':';
        }
        if index == bytes.len() {
            return timezone_follows.then_some((values[0], values[1], values[2], 0));
        }
        if colon && next == b':' {
            continue;
        }
        if matches!(next, b'.' | b',') {
            break;
        }
        if colon {
            return None;
        }
        index -= 1;
    }
    let length = bytes.len().checked_sub(index)?.min(6);
    if length == 0 {
        return None;
    }
    let micro = take(s, index, length)? * 10u32.pow(6 - length as u32);
    index += length;
    while bytes.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    if index < bytes.len() && !timezone_follows {
        return None;
    }
    Some((values[0], values[1], values[2], micro))
}
pub(super) fn timestamp(s: &str) -> Option<NaiveDateTime> {
    let s = s.replace("Z", "+00:00");
    let (d, end) = date(&s)?;
    if end == s.len() {
        return d.and_hms_opt(0, 0, 0);
    }
    let remaining = s.get(end..)?;
    let sep = remaining.chars().next()?;
    let time = remaining.get(sep.len_utf8()..)?;
    let (clockpart, offset) = time
        .find(['+', '-'])
        .map(|i| (&time[..i], Some(&time[i..])))
        .unwrap_or((time, None));
    let (h, m, sec, micro) = clock(clockpart, offset.is_some())?;
    let value = d.and_hms_micro_opt(h, m, sec, micro)?;
    let Some(offset) = offset else {
        return Some(value);
    };
    let sign = if offset.starts_with('-') { -1 } else { 1 };
    let (h, m, s, micro) = clock(&offset[1..], false)?;
    // CPython normalizes overflowing minutes/seconds in an offset, but rejects
    // a magnitude >= 24 hours. A zero offset ignores a fractional second.
    let seconds = i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s);
    let total = seconds * 1_000_000 + i64::from(if seconds == 0 { 0 } else { micro });
    if total >= 86_400_000_000 {
        return None;
    }
    let utc = value.checked_sub_signed(TimeDelta::microseconds(total * sign))?;
    (1..=9999).contains(&utc.year()).then_some(utc)
}
fn utc_string(d: NaiveDateTime) -> String {
    let micros = d.nanosecond() / 1000;
    if micros == 0 {
        d.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        format!("{}.{micros:06}Z", d.format("%Y-%m-%dT%H:%M:%S"))
    }
}
pub fn project(d: &Value) -> Value {
    let Some(now) = d["now"].as_str().and_then(timestamp) else {
        return json!({"error":"invalid-now"});
    };
    let collected = d["timestamp"]
        .as_str()
        .and_then(timestamp)
        .filter(|t| *t <= now);
    let mut limits = [("static", 720i64), ("behavior", 168), ("remote", 24)];
    if let Some(overrides) = d["overrides"].as_object() {
        for (k, v) in overrides {
            let Some((_, limit)) = limits.iter_mut().find(|(key, _)| key == k) else {
                return json!({"error":"Evidence kind must be static, behavior, or remote."});
            };
            let Some(hours) = v.as_i64().filter(|n| *n >= 1 && *n <= *limit) else {
                return json!({"error":format!("Evidence age for {k} must be a whole number between 1 and {limit} hours.")});
            };
            *limit = hours;
        }
    }
    let mut output = json!({});
    let mut states = Vec::new();
    for (k, hours) in limits {
        let active = k == "static"
            || k == "behavior" && d["has_stdio"] == true
            || k == "remote" && d["has_remote"] == true;
        let exp = if active {
            collected.and_then(|t| t.checked_add_signed(TimeDelta::hours(hours)))
        } else {
            None
        };
        if exp.is_some_and(|date| !(1..=9999).contains(&date.year())) {
            return json!({"overflow":"date value out of range"});
        }
        output[format!("{k}_expiry")] = json!(exp.map(utc_string));
        if active {
            states.push(
                exp.map(|t| if t > now { "fresh" } else { "stale" })
                    .unwrap_or("unknown"),
            );
        }
    }
    output["freshness"] = json!(if states.contains(&"stale") {
        "stale"
    } else if states.contains(&"unknown") {
        "unknown"
    } else {
        "fresh"
    });
    output
}

#[test]
fn week_dates_keep_the_cpython_time_separator_boundary() {
    for (source, expected) in [
        ("2025-W01-1200", "2024-12-30T12:00:00"),
        ("2025-W01-1T1200", "2024-12-30T12:00:00"),
        ("2025W011200", "2024-12-30T00:00:00"),
        ("2025-02-01T12345+05", "2025-02-01T07:34:00"),
        ("2025-02-01T12345678", "2025-02-01T12:34:56.780"),
    ] {
        let actual = timestamp(source).unwrap();
        let expected = NaiveDateTime::parse_from_str(expected, "%Y-%m-%dT%H:%M:%S%.f").unwrap();
        assert_eq!(actual, expected, "{source}");
    }
}
