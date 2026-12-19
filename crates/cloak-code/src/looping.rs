//! `/loop`: a prompt, or a slash command, run again and again while the
//! session is open. Local only: nothing is scheduled anywhere else, and
//! the loop ends with the session.
//!
//! ```text
//! /loop 5m check the CI run and tell me when it's green
//! /loop 1h /cost
//! /loop keep an eye on the test logs
//! ```
//!
//! With an interval (`30s`, `5m`, `2h`, `1h30m`; at least
//! [`MIN_INTERVAL`]) the next run starts that long after the last one
//! ended. Without one it's self-paced: each run's reply ends with a
//! `wake: 10m` line saying when to look again (or `wake: stop`), clamped
//! to [`SELF_MIN`]..[`SELF_MAX`], [`SELF_DEFAULT`] when it says nothing.
//!
//! The times here are plain [`Instant`]s passed in, so tests run the
//! loop on a made-up clock.

use std::time::{Duration, Instant};

/// The shortest interval `/loop` takes.
pub const MIN_INTERVAL: Duration = Duration::from_secs(10);
/// The longest interval `/loop` takes.
pub const MAX_INTERVAL: Duration = Duration::from_secs(7 * 24 * 3600);
/// The soonest a self-paced loop wakes.
pub const SELF_MIN: Duration = Duration::from_secs(60);
/// The latest a self-paced loop wakes.
pub const SELF_MAX: Duration = Duration::from_secs(3600);
/// When a self-paced loop wakes if the reply didn't say.
pub const SELF_DEFAULT: Duration = Duration::from_secs(600);

/// How often a loop runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pace {
    /// This long after the last run ended.
    Every(Duration),
    /// When the model says, within [`SELF_MIN`]..[`SELF_MAX`].
    SelfPaced,
}

/// When a self-paced reply said to look again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wake {
    /// After this long (not clamped yet).
    After(Duration),
    /// Not again: the loop is done.
    Stop,
    /// It didn't say.
    Unsaid,
}

/// What happens after a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    /// The next run is at this time.
    At(Instant),
    /// The loop ended, for this reason.
    Stop(String),
}

/// A running loop.
#[derive(Clone, Debug)]
pub struct Loop {
    /// What's run each time: a message, or a `/command`.
    pub prompt: String,
    /// How often.
    pub pace: Pace,
    /// When the next run starts.
    pub next: Instant,
    /// Runs so far.
    pub runs: u64,
    /// How long the last self-paced wait was (for the footer).
    pub last_wait: Option<Duration>,
}

/// A duration as `/loop` takes it: `30s`, `5m`, `2h`, `1d`, or parts
/// together (`1h30m`). A bare number is minutes.
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<u64>() {
        return Some(Duration::from_secs(n.checked_mul(60)?));
    }
    let mut total = 0u64;
    let mut num = String::new();
    let mut any = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let unit = match c {
            's' => 1,
            'm' if chars.peek() == Some(&'i') => {
                // `min`, `mins`.
                while chars.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
                    chars.next();
                }
                60
            }
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            _ => return None,
        };
        // `sec`, `hours`, `days`: the rest of the word.
        while chars.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
            chars.next();
        }
        let n: u64 = num.parse().ok()?;
        num.clear();
        total = total.checked_add(n.checked_mul(unit)?)?;
        any = true;
    }
    if !num.is_empty() || !any {
        return None;
    }
    Some(Duration::from_secs(total))
}

/// A duration for people: `45s`, `5m`, `1h 30m`, `2d`.
pub fn short(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 if s.is_multiple_of(60) => format!("{}m", s / 60),
        60..=3599 => format!("{}m {:02}s", s / 60, s % 60),
        3600..=86399 if s.is_multiple_of(3600) => format!("{}h", s / 3600),
        3600..=86399 => format!("{}h {}m", s / 3600, (s % 3600) / 60),
        _ if s.is_multiple_of(86400) => format!("{}d", s / 86400),
        _ => format!("{}d {}h", s / 86400, (s % 86400) / 3600),
    }
}

/// `/loop`'s words: an interval first (or none: self-paced), then the
/// prompt.
pub fn parse_args(args: &str) -> Result<(Pace, String), String> {
    let args = args.trim();
    let (first, rest) = match args.split_once(char::is_whitespace) {
        Some((a, b)) => (a, b.trim()),
        None => (args, ""),
    };
    let (pace, prompt) = match parse_duration(first) {
        Some(d) => (Pace::Every(d), rest),
        None => (Pace::SelfPaced, args),
    };
    if prompt.is_empty() {
        return Err(
            "what should run each time? `/loop 5m check the build`, or `/loop PROMPT` to let \
             the model pace it"
                .into(),
        );
    }
    if let Pace::Every(d) = pace {
        if d < MIN_INTERVAL {
            return Err(format!(
                "every {} is too often: the shortest interval is {}",
                short(d),
                short(MIN_INTERVAL)
            ));
        }
        if d > MAX_INTERVAL {
            return Err(format!(
                "the longest interval is {}: for longer, use `cloak code schedule add`",
                short(MAX_INTERVAL)
            ));
        }
    }
    Ok((pace, prompt.to_string()))
}

/// The `wake:` line at the end of a self-paced reply.
pub fn parse_wake(reply: &str) -> Wake {
    for line in reply.lines().rev().take(4) {
        let l = line
            .trim()
            .trim_matches(|c: char| c == '`' || c == '*' || c == '_')
            .trim()
            .to_ascii_lowercase();
        let Some(rest) = l.strip_prefix("wake:").or_else(|| l.strip_prefix("wake ")) else {
            continue;
        };
        let rest = rest.trim().trim_start_matches("in ").trim();
        if matches!(rest, "stop" | "never" | "done" | "none") {
            return Wake::Stop;
        }
        if let Some(d) = parse_duration(rest) {
            return Wake::After(d);
        }
    }
    Wake::Unsaid
}

/// A self-paced wait, kept within [`SELF_MIN`]..[`SELF_MAX`].
pub fn clamp(d: Duration) -> Duration {
    d.clamp(SELF_MIN, SELF_MAX)
}

impl Loop {
    /// A loop whose first run is now.
    pub fn new(prompt: &str, pace: Pace, now: Instant) -> Loop {
        Loop {
            prompt: prompt.to_string(),
            pace,
            next: now,
            runs: 0,
            last_wait: None,
        }
    }

    /// Whether the next run is due.
    pub fn due(&self, now: Instant) -> bool {
        now >= self.next
    }

    /// How long until the next run.
    pub fn until(&self, now: Instant) -> Duration {
        self.next.saturating_duration_since(now)
    }

    /// It runs a slash command, not a message.
    pub fn is_command(&self) -> bool {
        self.prompt.starts_with('/')
    }

    /// The note that goes with a self-paced message: how to say when to
    /// look again.
    pub fn note(&self) -> Option<String> {
        if self.pace != Pace::SelfPaced || self.is_command() {
            return None;
        }
        Some(format!(
            "This message repeats on a loop (run {}). End your reply with one line `wake: \
             DURATION` (like `wake: 10m`) for when to run it again, between {} and {}, or \
             `wake: stop` when there's nothing left to watch.",
            self.runs + 1,
            short(SELF_MIN),
            short(SELF_MAX)
        ))
    }

    /// After a run that ended at `now` with `reply` (the model's last
    /// answer; None for a command): when the next one is, or why not.
    pub fn ran(&mut self, now: Instant, reply: Option<&str>) -> Next {
        self.runs += 1;
        let wait = match self.pace {
            Pace::Every(d) => d,
            Pace::SelfPaced => match reply.map(parse_wake).unwrap_or(Wake::Unsaid) {
                Wake::Stop => {
                    return Next::Stop("the model said there's nothing left to watch".into());
                }
                Wake::After(d) => clamp(d),
                Wake::Unsaid => SELF_DEFAULT,
            },
        };
        self.last_wait = Some(wait);
        self.next = now + wait;
        Next::At(self.next)
    }

    /// How it's paced, for people: `every 5m`, `self-paced`.
    pub fn describe(&self) -> String {
        match self.pace {
            Pace::Every(d) => format!("every {}", short(d)),
            Pace::SelfPaced => "self-paced".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30s"), Some(secs(30)));
        assert_eq!(parse_duration("5m"), Some(secs(300)));
        assert_eq!(parse_duration("5"), Some(secs(300)));
        assert_eq!(parse_duration("2h"), Some(secs(7200)));
        assert_eq!(parse_duration("1h30m"), Some(secs(5400)));
        assert_eq!(parse_duration("10 min"), None);
        assert_eq!(parse_duration("10min"), Some(secs(600)));
        assert_eq!(parse_duration("1d"), Some(secs(86400)));
        assert_eq!(parse_duration("check"), None);
        assert_eq!(parse_duration("5x"), None);
        assert_eq!(parse_duration("m"), None);
        assert_eq!(short(secs(45)), "45s");
        assert_eq!(short(secs(300)), "5m");
        assert_eq!(short(secs(5400)), "1h 30m");
        assert_eq!(short(secs(90)), "1m 30s");
    }

    #[test]
    fn arguments() {
        assert_eq!(
            parse_args("5m check the build").unwrap(),
            (Pace::Every(secs(300)), "check the build".into())
        );
        assert_eq!(
            parse_args("check the build").unwrap(),
            (Pace::SelfPaced, "check the build".into())
        );
        assert_eq!(
            parse_args("1h /cost").unwrap(),
            (Pace::Every(secs(3600)), "/cost".into())
        );
        assert!(parse_args("5m").is_err());
        assert!(parse_args("").is_err());
        assert!(parse_args("2s ping").unwrap_err().contains("too often"));
        assert!(parse_args("30d ping").unwrap_err().contains("schedule add"));
    }

    /// Intervals on a made-up clock: the first run is at once, each next
    /// one the interval after the last ended (however long it took).
    #[test]
    fn intervals_on_a_fake_clock() {
        let t0 = Instant::now();
        let mut l = Loop::new("check", Pace::Every(secs(300)), t0);
        assert!(l.due(t0));
        // The run took 40s.
        let ended = t0 + secs(40);
        assert_eq!(l.ran(ended, Some("ok")), Next::At(ended + secs(300)));
        assert!(!l.due(ended + secs(299)));
        assert_eq!(l.until(ended + secs(200)), secs(100));
        assert!(l.due(ended + secs(300)));
        // A reply's `wake:` means nothing with a fixed interval.
        let ended = ended + secs(310);
        assert_eq!(l.ran(ended, Some("wake: 1m")), Next::At(ended + secs(300)));
        assert_eq!(l.runs, 2);
        assert_eq!(l.describe(), "every 5m");
        assert!(l.note().is_none());
    }

    /// Self-paced: the reply says when, kept within the bounds; nothing
    /// said is the default; `wake: stop` ends it.
    #[test]
    fn self_paced_is_clamped() {
        let t0 = Instant::now();
        let mut l = Loop::new("watch the logs", Pace::SelfPaced, t0);
        assert!(l.note().unwrap().contains("wake: 10m"));
        assert_eq!(
            l.ran(t0, Some("All quiet.\nwake: 5s")),
            Next::At(t0 + SELF_MIN)
        );
        assert_eq!(l.ran(t0, Some("**wake: 3h**")), Next::At(t0 + SELF_MAX));
        assert_eq!(l.ran(t0, Some("`wake: in 20m`")), Next::At(t0 + secs(1200)));
        assert_eq!(l.ran(t0, Some("no line")), Next::At(t0 + SELF_DEFAULT));
        assert_eq!(l.last_wait, Some(SELF_DEFAULT));
        assert!(matches!(
            l.ran(t0, Some("Deployed.\n\nwake: stop")),
            Next::Stop(_)
        ));
        // A command can't say: the default.
        let mut c = Loop::new("/cost", Pace::SelfPaced, t0);
        assert!(c.note().is_none());
        assert_eq!(c.ran(t0, None), Next::At(t0 + SELF_DEFAULT));
    }
}
