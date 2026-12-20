//! Cron times: `MIN HOUR DAY MONTH WEEKDAY`, with `*`, lists (`1,15`),
//! ranges (`1-5`), steps (`*/15`, `0-30/10`), month and weekday names
//! (`jan`, `mon-fri`), and `@hourly`, `@daily`, `@weekly`, `@monthly`,
//! `@yearly`. As in cron, when both the day and the weekday are given a
//! time matches either.
//!
//! cloak doesn't keep time itself: a schedule becomes the system's own
//! timer ([`super::timers`]), so the fields are kept as lists of values
//! each timer format can spell out.

use std::fmt;

/// One field: its values, and whether it was `*` (any).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The values, sorted, no repeats.
    pub values: Vec<u8>,
    /// Written as `*` (or `*/1`): every value.
    pub any: bool,
}

/// A parsed cron time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cron {
    /// 0–59.
    pub minute: Field,
    /// 0–23.
    pub hour: Field,
    /// 1–31.
    pub day: Field,
    /// 1–12.
    pub month: Field,
    /// 0–6, Sunday 0.
    pub weekday: Field,
    text: String,
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

fn value(s: &str, lo: u8, hi: u8, names: &[&str], name_base: u8) -> Result<u8, String> {
    let l = s.to_ascii_lowercase();
    if let Some(i) = names.iter().position(|n| l.starts_with(n) && l.len() <= 9) {
        return Ok(i as u8 + name_base);
    }
    let v: u8 = s.parse().map_err(|_| format!("`{s}` isn't a number"))?;
    if v < lo || v > hi {
        return Err(format!("{v} is out of range ({lo}–{hi})"));
    }
    Ok(v)
}

fn field(s: &str, lo: u8, hi: u8, names: &[&str], name_base: u8) -> Result<Field, String> {
    let mut values = Vec::new();
    let mut any = false;
    for item in s.split(',') {
        let (range, step) = match item.split_once('/') {
            Some((r, st)) => {
                let st: u8 = st.parse().map_err(|_| format!("`{st}` isn't a step"))?;
                if st == 0 {
                    return Err("a step of 0".into());
                }
                (r, st)
            }
            None => (item, 1),
        };
        let (a, b) = if range == "*" {
            if step == 1 {
                any = true;
            }
            (lo, hi)
        } else if let Some((a, b)) = range.split_once('-') {
            (
                value(a, lo, hi, names, name_base)?,
                value(b, lo, hi, names, name_base)?,
            )
        } else {
            let a = value(range, lo, hi, names, name_base)?;
            // `5/10`: from 5 to the end, every 10.
            (a, if step > 1 { hi } else { a })
        };
        if a > b {
            return Err(format!("the range {range} runs backwards"));
        }
        values.extend((a..=b).step_by(step as usize));
    }
    values.sort_unstable();
    values.dedup();
    Ok(Field { values, any })
}

impl Cron {
    /// Parses a cron time (five fields, or an `@` name).
    pub fn parse(s: &str) -> Result<Cron, String> {
        let text = s.trim().to_string();
        let expanded = match text.to_ascii_lowercase().as_str() {
            "@hourly" => "0 * * * *".to_string(),
            "@daily" | "@midnight" => "0 0 * * *".to_string(),
            "@weekly" => "0 0 * * 0".to_string(),
            "@monthly" => "0 0 1 * *".to_string(),
            "@yearly" | "@annually" => "0 0 1 1 *".to_string(),
            t if t.starts_with('@') => {
                return Err(format!(
                    "`{text}` isn't one of @hourly, @daily, @weekly, @monthly, @yearly"
                ));
            }
            _ => text.clone(),
        };
        let parts: Vec<&str> = expanded.split_whitespace().collect();
        let [mi, h, d, mo, w] = parts[..] else {
            return Err(format!(
                "`{text}` needs five fields: minute hour day month weekday (like `0 7 * * \
                 1-5`, weekdays at 07:00)"
            ));
        };
        let named = |what: &str, r: Result<Field, String>| r.map_err(|e| format!("{what}: {e}"));
        let mut weekday = named("weekday", field(w, 0, 7, &DAYS, 0))?;
        // 7 is Sunday too.
        if weekday.values.contains(&7) {
            weekday.values.retain(|&v| v != 7);
            if !weekday.values.contains(&0) {
                weekday.values.insert(0, 0);
            }
        }
        if weekday.values.len() == 7 {
            weekday.any = true;
        }
        Ok(Cron {
            minute: named("minute", field(mi, 0, 59, &[], 0))?,
            hour: named("hour", field(h, 0, 23, &[], 0))?,
            day: named("day", field(d, 1, 31, &[], 0))?,
            month: named("month", field(mo, 1, 12, &MONTHS, 1))?,
            weekday,
            text,
        })
    }

    /// Whether this minute matches: `minute hour day month weekday`
    /// (Sunday 0).
    pub fn matches(&self, minute: u8, hour: u8, day: u8, month: u8, weekday: u8) -> bool {
        let has = |f: &Field, v: u8| f.values.contains(&v);
        let date = match (self.day.any, self.weekday.any) {
            (true, true) => true,
            (false, true) => has(&self.day, day),
            (true, false) => has(&self.weekday, weekday),
            (false, false) => has(&self.day, day) || has(&self.weekday, weekday),
        };
        has(&self.minute, minute) && has(&self.hour, hour) && has(&self.month, month) && date
    }

    /// The weekday's short English name (Sunday 0), as timers spell it.
    pub fn day_name(d: u8) -> &'static str {
        ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][d as usize % 7]
    }
}

impl fmt::Display for Cron {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields() {
        let c = Cron::parse("*/15 9-17 * * mon-fri").unwrap();
        assert_eq!(c.minute.values, vec![0, 15, 30, 45]);
        assert!(!c.minute.any);
        assert_eq!(c.hour.values, (9..=17).collect::<Vec<_>>());
        assert!(c.day.any && c.month.any);
        assert_eq!(c.weekday.values, vec![1, 2, 3, 4, 5]);
        let c = Cron::parse("0 0 1,15 jan,jul 7").unwrap();
        assert_eq!(c.day.values, vec![1, 15]);
        assert_eq!(c.month.values, vec![1, 7]);
        assert_eq!(c.weekday.values, vec![0]);
        let c = Cron::parse("@daily").unwrap();
        assert_eq!(c.minute.values, vec![0]);
        assert_eq!(c.to_string(), "@daily");
        assert_eq!(
            Cron::parse("5/20 * * * *").unwrap().minute.values,
            vec![5, 25, 45]
        );
        assert!(Cron::parse("* * * *").unwrap_err().contains("five fields"));
        assert!(Cron::parse("60 * * * *").unwrap_err().contains("minute"));
        assert!(
            Cron::parse("0 5-1 * * *")
                .unwrap_err()
                .contains("backwards")
        );
        assert!(Cron::parse("@sometimes").is_err());
        assert!(Cron::parse("*/0 * * * *").is_err());
    }

    #[test]
    fn matching_is_crons() {
        let c = Cron::parse("30 7 * * 1-5").unwrap();
        assert!(c.matches(30, 7, 3, 6, 1));
        assert!(!c.matches(30, 7, 3, 6, 6));
        assert!(!c.matches(31, 7, 3, 6, 1));
        // Day and weekday both given: either.
        let c = Cron::parse("0 0 13 * 5").unwrap();
        assert!(c.matches(0, 0, 13, 2, 2));
        assert!(c.matches(0, 0, 9, 2, 5));
        assert!(!c.matches(0, 0, 9, 2, 4));
    }
}
