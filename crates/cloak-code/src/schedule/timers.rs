//! The system's own timers, written and removed by cloak (never by hand):
//!
//! - Linux: a systemd user timer and service,
//!   `~/.config/systemd/user/cloak-code-ID.{timer,service}`, enabled with
//!   `systemctl --user`;
//! - macOS: a launchd agent, `~/Library/LaunchAgents/local.cloak.code.ID.plist`,
//!   loaded with `launchctl`;
//! - Windows: a Task Scheduler task `\cloak-code\ID`, from an XML file
//!   kept in `%LOCALAPPDATA%\cloak\code\tasks` and registered with
//!   `schtasks`.
//!
//! Each runs `cloak code schedule run-now ID`, which goes to the project's
//! folder from the sealed record, its output thrown away (the run is
//! logged sealed instead, see [`super`]). The files hold no prompt, no
//! project path and no cron time (the timer's own times are there, as it
//! needs them), only the schedule's id; they're readable by you alone.
//!
//! With `CLOAK_CODE_TIMER_DIR` set, the files go there and nothing is
//! enabled or registered: for tests, and to look before installing.

use std::path::{Path, PathBuf};

use super::Schedule;
use super::cron::{Cron, Field};

/// Which kind of timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A systemd user timer (Linux, and other Unix systems with systemd).
    Systemd,
    /// A launchd agent (macOS).
    Launchd,
    /// A Task Scheduler task (Windows).
    TaskScheduler,
}

impl Kind {
    /// This system's.
    pub fn here() -> Kind {
        if cfg!(target_os = "macos") {
            Kind::Launchd
        } else if cfg!(windows) {
            Kind::TaskScheduler
        } else {
            Kind::Systemd
        }
    }

    /// For people.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Systemd => "systemd user timer",
            Kind::Launchd => "launchd agent",
            Kind::TaskScheduler => "Task Scheduler task",
        }
    }
}

/// Where timers go and whether they're switched on.
#[derive(Clone, Debug)]
pub struct Timers {
    /// The kind.
    pub kind: Kind,
    /// The folder for their files.
    pub dir: PathBuf,
    /// Enable or register them (off: the files only).
    pub activate: bool,
}

/// What a timer runs: the program and its arguments, and the
/// environment it needs.
#[derive(Clone, Debug, Default)]
pub struct Exec {
    /// The program, then its arguments.
    pub argv: Vec<String>,
    /// Variables to set (`CLOAK_CONFIG_DIR` when it was set).
    pub env: Vec<(String, String)>,
}

/// The most entries a launchd agent gets.
const MAX_LAUNCHD: usize = 2000;
/// The most triggers a Task Scheduler task takes.
const MAX_TASK_TRIGGERS: usize = 48;

impl Timers {
    /// This system's timers in their usual place, or the files only in
    /// `CLOAK_CODE_TIMER_DIR`.
    pub fn here() -> Result<Timers, String> {
        let kind = Kind::here();
        if let Some(d) = std::env::var_os("CLOAK_CODE_TIMER_DIR").filter(|d| !d.is_empty()) {
            return Ok(Timers {
                kind,
                dir: d.into(),
                activate: false,
            });
        }
        let home = || std::env::var_os("HOME").map(PathBuf::from);
        let dir = match kind {
            Kind::Systemd => std::env::var_os("XDG_CONFIG_HOME")
                .filter(|d| !d.is_empty())
                .map(PathBuf::from)
                .or_else(|| home().map(|h| h.join(".config")))
                .map(|d| d.join("systemd").join("user")),
            Kind::Launchd => home().map(|h| h.join("Library").join("LaunchAgents")),
            Kind::TaskScheduler => std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .map(|d| d.join("cloak").join("code").join("tasks")),
        }
        .ok_or("there's no folder for the timer (is HOME set?)")?;
        Ok(Timers {
            kind,
            dir,
            activate: true,
        })
    }

    /// The unit, plist or task name.
    fn base(id: &str) -> String {
        format!("cloak-code-{id}")
    }

    /// The task's name in Task Scheduler.
    fn task_name(id: &str) -> String {
        format!("cloak-code\\{id}")
    }

    /// The files a schedule's timer is, with their text.
    pub fn files(&self, s: &Schedule, exec: &Exec) -> Result<Vec<(PathBuf, String)>, String> {
        check_values(s, exec)?;
        let cron = Cron::parse(&s.cron)?;
        let base = Self::base(&s.id);
        Ok(match self.kind {
            Kind::Systemd => vec![
                (
                    self.dir.join(format!("{base}.service")),
                    systemd_service(s, exec),
                ),
                (
                    self.dir.join(format!("{base}.timer")),
                    systemd_timer(s, &cron),
                ),
            ],
            Kind::Launchd => vec![(
                self.dir.join(format!("local.cloak.code.{}.plist", s.id)),
                launchd_plist(s, &cron, exec)?,
            )],
            Kind::TaskScheduler => vec![(
                self.dir.join(format!("{base}.xml")),
                task_xml(s, &cron, exec)?,
            )],
        })
    }

    /// The commands that switch a schedule's timer on.
    pub fn install_commands(&self, s: &Schedule) -> Vec<Vec<String>> {
        let base = Self::base(&s.id);
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        match self.kind {
            Kind::Systemd => vec![
                v(&["systemctl", "--user", "daemon-reload"]),
                v(&[
                    "systemctl",
                    "--user",
                    "enable",
                    "--now",
                    &format!("{base}.timer"),
                ]),
            ],
            Kind::Launchd => vec![v(&[
                "launchctl",
                "load",
                "-w",
                &self.plist(&s.id).to_string_lossy(),
            ])],
            Kind::TaskScheduler => vec![v(&[
                "schtasks",
                "/Create",
                "/TN",
                &Self::task_name(&s.id),
                "/XML",
                &self.dir.join(format!("{base}.xml")).to_string_lossy(),
                "/F",
            ])],
        }
    }

    /// The commands that switch it off (before its files go).
    pub fn remove_commands(&self, id: &str) -> Vec<Vec<String>> {
        let base = Self::base(id);
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        match self.kind {
            Kind::Systemd => vec![v(&[
                "systemctl",
                "--user",
                "disable",
                "--now",
                &format!("{base}.timer"),
            ])],
            Kind::Launchd => vec![v(&[
                "launchctl",
                "unload",
                "-w",
                &self.plist(id).to_string_lossy(),
            ])],
            Kind::TaskScheduler => {
                vec![v(&[
                    "schtasks",
                    "/Delete",
                    "/TN",
                    &Self::task_name(id),
                    "/F",
                ])]
            }
        }
    }

    fn plist(&self, id: &str) -> PathBuf {
        self.dir.join(format!("local.cloak.code.{id}.plist"))
    }

    /// Every file a schedule's timer has (to remove), whichever exist.
    pub fn paths(&self, id: &str) -> Vec<PathBuf> {
        let base = Self::base(id);
        match self.kind {
            Kind::Systemd => vec![
                self.dir.join(format!("{base}.timer")),
                self.dir.join(format!("{base}.service")),
            ],
            Kind::Launchd => vec![self.plist(id)],
            Kind::TaskScheduler => vec![self.dir.join(format!("{base}.xml"))],
        }
    }

    /// Writes the timer's files and, unless only files were asked for,
    /// switches it on. Returns what was done, for people.
    pub fn install(&self, s: &Schedule, exec: &Exec) -> Result<Vec<String>, String> {
        let files = self.files(s, exec)?;
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| format!("making {}: {e}", self.dir.display()))?;
        let mut said = Vec::new();
        for (p, text) in &files {
            write_file(p, text, self.kind == Kind::TaskScheduler)?;
            said.push(format!("wrote {}", p.display()));
        }
        if !self.activate {
            said.push(
                "not switched on: CLOAK_CODE_TIMER_DIR is set, so only the files were written"
                    .into(),
            );
            return Ok(said);
        }
        for c in self.install_commands(s) {
            if let Err(e) = run(&c) {
                // Leave nothing half made.
                for (p, _) in &files {
                    let _ = std::fs::remove_file(p);
                }
                return Err(format!("switching the {} on: {e}", self.kind.name()));
            }
            said.push(format!("ran {}", c.join(" ")));
        }
        Ok(said)
    }

    /// Switches a schedule's timer off and removes its files.
    pub fn remove(&self, id: &str) -> Vec<String> {
        let mut said = Vec::new();
        if self.activate {
            for c in self.remove_commands(id) {
                match run(&c) {
                    Ok(()) => said.push(format!("ran {}", c.join(" "))),
                    Err(e) => said.push(format!("{} (already off?): {e}", c.join(" "))),
                }
            }
        }
        for p in self.paths(id) {
            if std::fs::remove_file(&p).is_ok() {
                said.push(format!("removed {}", p.display()));
            }
        }
        if self.activate && self.kind == Kind::Systemd {
            let _ = run(&["systemctl".into(), "--user".into(), "daemon-reload".into()]);
        }
        said
    }
}

/// Writes a timer file (a task's XML as UTF-16, as schtasks reads it).
fn write_file(p: &Path, text: &str, utf16: bool) -> Result<(), String> {
    let bytes: Vec<u8> = if utf16 {
        let mut b = vec![0xff, 0xfe];
        for u in text.encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b
    } else {
        text.as_bytes().to_vec()
    };
    // Readable by you alone.
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let w = |e: std::io::Error| format!("writing {}: {e}", p.display());
    let mut f = o.open(p).map_err(w)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(w)?;
    }
    std::io::Write::write_all(&mut f, &bytes).map_err(w)
}

/// Runs a local command (systemctl, launchctl, schtasks), quietly.
fn run(argv: &[String]) -> Result<(), String> {
    let out = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{}: {e}", argv[0]))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(cloak_reqwest::safe::text(String::from_utf8_lossy(&out.stderr).trim()).into_owned())
    }
}

const HEADER: &str = "Made by cloak (`cloak code schedule add`); `cloak code schedule remove` \
                      removes it. Don't edit: cloak rewrites it.";

/// Refuses a value that would break out of its place in a unit, plist or
/// task file: a line break (a new `ExecStart=` or section in a unit) or
/// any other control character (which XML can't hold, and launchd and
/// Task Scheduler would read differently). Every value written goes
/// through here first, so nothing is written for a schedule with one.
fn check_value(what: &str, v: &str) -> Result<(), String> {
    if let Some(c) = v.chars().find(|c| c.is_control()) {
        return Err(format!(
            "{what} holds a control character ({}): a timer file can't safely hold it, so \
             nothing was written",
            c.escape_unicode()
        ));
    }
    Ok(())
}

/// [`check_value`] for everything a schedule's timer files hold: its id,
/// the program and arguments, and each variable's name (which also may
/// not hold `=` or be empty) and value.
fn check_values(s: &Schedule, exec: &Exec) -> Result<(), String> {
    check_value("the schedule's id", &s.id)?;
    for a in &exec.argv {
        check_value("an argument of the command", a)?;
    }
    for (k, v) in &exec.env {
        check_value("a variable's name", k)?;
        if k.is_empty() || k.contains('=') {
            return Err(format!(
                "`{k}` won't do as a variable's name in a timer file: nothing was written"
            ));
        }
        check_value(&format!("the variable {k}"), v)?;
    }
    Ok(())
}

/// One systemd `ExecStart=` word: quoted, `%` and `$` escaped.
fn systemd_word(s: &str) -> String {
    let e = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    format!("\"{e}\"")
}

fn systemd_service(s: &Schedule, exec: &Exec) -> String {
    let cmd: Vec<String> = exec.argv.iter().map(|a| systemd_word(a)).collect();
    // No working folder: the project's path stays in the sealed record,
    // and `run-now` goes there itself.
    let mut out = format!(
        "# {HEADER}\n[Unit]\nDescription=cloak code schedule {}\n\n[Service]\nType=oneshot\n\
         ExecStart={}\n",
        s.id,
        cmd.join(" ")
    );
    for (k, v) in &exec.env {
        out.push_str(&format!(
            "Environment={}\n",
            systemd_word(&format!("{k}={v}"))
        ));
    }
    // The run is logged sealed; nothing in the journal.
    out.push_str("StandardOutput=null\nStandardError=null\nNice=10\n");
    out
}

/// A systemd `OnCalendar=` list of values.
fn sd_list(f: &Field, two: bool) -> String {
    if f.any {
        return "*".into();
    }
    f.values
        .iter()
        .map(|v| {
            if two {
                format!("{v:02}")
            } else {
                v.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// The `OnCalendar=` lines for a cron time (two when both the day and
/// the weekday are given: cron takes either).
pub fn on_calendar(c: &Cron) -> Vec<String> {
    let time = format!("{}:{}:00", sd_list(&c.hour, true), sd_list(&c.minute, true));
    let month = sd_list(&c.month, true);
    let days = |f: &Field| {
        f.values
            .iter()
            .map(|d| Cron::day_name(*d))
            .collect::<Vec<_>>()
            .join(",")
    };
    match (c.day.any, c.weekday.any) {
        (_, true) => vec![format!("*-{month}-{} {time}", sd_list(&c.day, true))],
        (true, false) => vec![format!("{} *-{month}-* {time}", days(&c.weekday))],
        (false, false) => vec![
            format!("*-{month}-{} {time}", sd_list(&c.day, true)),
            format!("{} *-{month}-* {time}", days(&c.weekday)),
        ],
    }
}

fn systemd_timer(s: &Schedule, c: &Cron) -> String {
    let mut out = format!(
        "# {HEADER}\n[Unit]\nDescription=cloak code schedule {}\n\n[Timer]\n",
        s.id
    );
    for l in on_calendar(c) {
        out.push_str(&format!("OnCalendar={l}\n"));
    }
    out.push_str("Persistent=false\n\n[Install]\nWantedBy=timers.target\n");
    out
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// launchd's `StartCalendarInterval` entries: every combination of the
/// fields given (a field that's `*` is left out).
pub fn calendar_intervals(c: &Cron) -> Result<Vec<Vec<(&'static str, u8)>>, String> {
    let mut sets: Vec<Vec<Vec<(&'static str, u8)>>> = Vec::new();
    let date_ways: Vec<(&str, &Field)> = match (c.day.any, c.weekday.any) {
        (true, true) => vec![],
        (false, true) => vec![("Day", &c.day)],
        (true, false) => vec![("Weekday", &c.weekday)],
        (false, false) => vec![("Day", &c.day), ("Weekday", &c.weekday)],
    };
    let ways: Vec<Option<(&'static str, &Field)>> = if date_ways.is_empty() {
        vec![None]
    } else {
        date_ways
            .into_iter()
            .map(|(k, f)| Some((if k == "Day" { "Day" } else { "Weekday" }, f)))
            .collect()
    };
    for way in ways {
        let mut fields: Vec<(&'static str, &Field)> = vec![
            ("Minute", &c.minute),
            ("Hour", &c.hour),
            ("Month", &c.month),
        ];
        if let Some(w) = way {
            fields.push(w);
        }
        let mut combos: Vec<Vec<(&'static str, u8)>> = vec![Vec::new()];
        for (k, f) in fields {
            if f.any {
                continue;
            }
            let mut next = Vec::new();
            for c in &combos {
                for v in &f.values {
                    let mut c = c.clone();
                    c.push((k, *v));
                    next.push(c);
                }
            }
            combos = next;
            if combos.len() > MAX_LAUNCHD {
                return Err(format!(
                    "`{c}` comes to more than {MAX_LAUNCHD} launchd entries: give fewer times"
                ));
            }
        }
        sets.push(combos);
    }
    Ok(sets.into_iter().flatten().collect())
}

fn launchd_plist(s: &Schedule, c: &Cron, exec: &Exec) -> Result<String, String> {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD \
         PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<!-- {} -->\n\
         <plist version=\"1.0\">\n<dict>\n  <key>Label</key>\n  \
         <string>local.cloak.code.{}</string>\n  <key>ProgramArguments</key>\n  <array>\n",
        xml(HEADER),
        xml(&s.id)
    );
    for a in &exec.argv {
        out.push_str(&format!("    <string>{}</string>\n", xml(a)));
    }
    out.push_str("  </array>\n");
    if !exec.env.is_empty() {
        out.push_str("  <key>EnvironmentVariables</key>\n  <dict>\n");
        for (k, v) in &exec.env {
            out.push_str(&format!(
                "    <key>{}</key>\n    <string>{}</string>\n",
                xml(k),
                xml(v)
            ));
        }
        out.push_str("  </dict>\n");
    }
    out.push_str("  <key>StartCalendarInterval</key>\n  <array>\n");
    for entry in calendar_intervals(c)? {
        out.push_str("    <dict>");
        for (k, v) in entry {
            out.push_str(&format!("<key>{k}</key><integer>{v}</integer>"));
        }
        out.push_str("</dict>\n");
    }
    out.push_str(
        "  </array>\n  <key>StandardOutPath</key>\n  <string>/dev/null</string>\n  \
         <key>StandardErrorPath</key>\n  <string>/dev/null</string>\n  \
         <key>ProcessType</key>\n  <string>Background</string>\n</dict>\n</plist>\n",
    );
    Ok(out)
}

/// One Windows command-line argument, quoted where it needs it.
fn win_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0;
    for ch in a.chars() {
        match ch {
            '\\' => slashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            c => {
                out.push_str(&"\\".repeat(slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}

const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DAY_NAMES: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// The calendar parts of a task's triggers (one, or two when both the
/// day and the weekday are given).
fn task_schedules(c: &Cron) -> Vec<String> {
    let months = || {
        let all: Vec<u8> = (1..=12).collect();
        let v = if c.month.any { &all } else { &c.month.values };
        let m: String = v
            .iter()
            .map(|m| format!("<{}/>", MONTH_NAMES[*m as usize - 1]))
            .collect();
        format!("<Months>{m}</Months>")
    };
    let week_days = || {
        let d: String = c
            .weekday
            .values
            .iter()
            .map(|d| format!("<{}/>", DAY_NAMES[*d as usize]))
            .collect();
        format!("<DaysOfWeek>{d}</DaysOfWeek>")
    };
    let by_month = |days: &[u8]| {
        let d: String = days.iter().map(|d| format!("<Day>{d}</Day>")).collect();
        format!(
            "<ScheduleByMonth><DaysOfMonth>{d}</DaysOfMonth>{}</ScheduleByMonth>",
            months()
        )
    };
    let by_weekday = || {
        if c.month.any {
            format!(
                "<ScheduleByWeek><WeeksInterval>1</WeeksInterval>{}</ScheduleByWeek>",
                week_days()
            )
        } else {
            format!(
                "<ScheduleByMonthDayOfWeek><Weeks><Week>1</Week><Week>2</Week><Week>3</Week>\
                 <Week>4</Week><Week>Last</Week></Weeks>{}{}</ScheduleByMonthDayOfWeek>",
                week_days(),
                months()
            )
        }
    };
    match (c.day.any, c.weekday.any) {
        (true, true) if c.month.any => {
            vec!["<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>".into()]
        }
        (true, true) => vec![by_month(&(1..=31).collect::<Vec<_>>())],
        (false, true) => vec![by_month(&c.day.values)],
        (true, false) => vec![by_weekday()],
        (false, false) => vec![by_month(&c.day.values), by_weekday()],
    }
}

/// When in the day a task's triggers start, and how they repeat: each
/// (hour, minute), or one start repeating every few minutes all day.
/// A task's start times (hour, minute) and the repeat in minutes, if any.
type Times = (Vec<(u8, u8)>, Option<u8>);

fn task_times(c: &Cron, per_time: usize) -> Result<Times, String> {
    let all = |f: &Field, n: u8| -> Vec<u8> {
        if f.any {
            (0..n).collect()
        } else {
            f.values.clone()
        }
    };
    let (hours, minutes) = (all(&c.hour, 24), all(&c.minute, 60));
    if hours.len() * minutes.len() * per_time <= MAX_TASK_TRIGGERS {
        let times = hours
            .iter()
            .flat_map(|h| minutes.iter().map(move |m| (*h, *m)))
            .collect();
        return Ok((times, None));
    }
    // Every hour, every N minutes from M (M < N, N divides 60): one start
    // that repeats.
    if c.hour.any {
        let step = if minutes.len() > 1 {
            minutes[1] - minutes[0]
        } else {
            60
        };
        let even = minutes.windows(2).all(|w| w[1] - w[0] == step);
        if even && 60 % step == 0 && minutes[0] < step {
            return Ok((vec![(0, minutes[0])], Some(step)));
        }
    }
    Err(format!(
        "`{c}` is too many times a day for a Task Scheduler task (at most \
         {MAX_TASK_TRIGGERS} start times, or every few minutes all day): give fewer"
    ))
}

fn task_xml(s: &Schedule, c: &Cron, exec: &Exec) -> Result<String, String> {
    let schedules = task_schedules(c);
    let (times, repeat) = task_times(c, schedules.len())?;
    let mut triggers = String::new();
    for (h, m) in &times {
        for sch in &schedules {
            let rep = repeat
                .map(|r| {
                    format!(
                        "<Repetition><Interval>PT{r}M</Interval><Duration>P1D</Duration>\
                         </Repetition>"
                    )
                })
                .unwrap_or_default();
            triggers.push_str(&format!(
                "    <CalendarTrigger>{rep}<StartBoundary>2000-01-01T{h:02}:{m:02}:00\
                 </StartBoundary><Enabled>true</Enabled>{sch}</CalendarTrigger>\n"
            ));
        }
    }
    let (cmd, args) = exec.argv.split_first().ok_or("nothing to run")?;
    let args: Vec<String> = args.iter().map(|a| win_arg(a)).collect();
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<!-- {} -->\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n  \
         <RegistrationInfo><Description>cloak code schedule {}</Description></RegistrationInfo>\n  \
         <Triggers>\n{triggers}  </Triggers>\n  \
         <Principals><Principal id=\"Author\"><LogonType>InteractiveToken</LogonType>\
         <RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n  \
         <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\
         <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\
         <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\
         <StartWhenAvailable>false</StartWhenAvailable><Hidden>true</Hidden>\
         <Priority>7</Priority></Settings>\n  \
         <Actions Context=\"Author\"><Exec><Command>{}</Command><Arguments>{}</Arguments>\
         </Exec></Actions>\n</Task>\n",
        xml(HEADER),
        xml(&s.id),
        xml(cmd),
        xml(&args.join(" ")),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendars() {
        let c = Cron::parse("30 7 * * 1-5").unwrap();
        assert_eq!(on_calendar(&c), vec!["Mon,Tue,Wed,Thu,Fri *-*-* 07:30:00"]);
        let c = Cron::parse("*/15 * * * *").unwrap();
        assert_eq!(on_calendar(&c), vec!["*-*-* *:00,15,30,45:00"]);
        let c = Cron::parse("0 0 13 * 5").unwrap();
        assert_eq!(
            on_calendar(&c),
            vec!["*-*-13 00:00:00", "Fri *-*-* 00:00:00"]
        );
        let c = Cron::parse("0 9 1 jan,jul *").unwrap();
        assert_eq!(on_calendar(&c), vec!["*-01,07-01 09:00:00"]);
        let c = Cron::parse("0 7 * * 1,3").unwrap();
        let v = calendar_intervals(&c).unwrap();
        assert_eq!(
            v,
            vec![
                vec![("Minute", 0), ("Hour", 7), ("Weekday", 1)],
                vec![("Minute", 0), ("Hour", 7), ("Weekday", 3)],
            ]
        );
        assert!(calendar_intervals(&Cron::parse("* * * * *").unwrap()).unwrap() == vec![vec![]]);
    }

    /// The timer files hold neither the project's path nor the prompt nor
    /// the cron line, on any system.
    #[test]
    fn files_hold_only_the_id() {
        let s = Schedule {
            id: "0a1b2c3d".into(),
            cron: "17 6 * * 1-5".into(),
            prompt: "summarize acme's tickets".into(),
            project: PathBuf::from("/home/ann/clients/acme-secret"),
            created: 0,
            run: Default::default(),
        };
        let c = Cron::parse(&s.cron).unwrap();
        let exec = Exec {
            argv: vec![
                "cloak".into(),
                "code".into(),
                "schedule".into(),
                "run-now".into(),
            ],
            env: Vec::new(),
        };
        for text in [
            systemd_service(&s, &exec),
            systemd_timer(&s, &c),
            launchd_plist(&s, &c, &exec).unwrap(),
            task_xml(&s, &c, &exec).unwrap(),
        ] {
            assert!(text.contains(&s.id), "{text}");
            for never in ["acme", "/home/ann", "17 6 * * 1-5", "WorkingDirectory"] {
                assert!(!text.contains(never), "{never} in {text}");
            }
        }
        let d = std::env::temp_dir().join(format!("cloak-timer-{}", std::process::id()));
        write_file(&d, "x", false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&d).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_file(&d);
    }

    #[test]
    fn task_triggers() {
        let c = Cron::parse("*/5 * * * *").unwrap();
        let (times, rep) = task_times(&c, 1).unwrap();
        assert_eq!((times, rep), (vec![(0, 0)], Some(5)));
        let c = Cron::parse("0 9,17 * * 1-5").unwrap();
        let (times, rep) = task_times(&c, 1).unwrap();
        assert_eq!((times, rep), (vec![(9, 0), (17, 0)], None));
        assert!(task_times(&Cron::parse("7,9,11 * * * *").unwrap(), 1).is_err());
        // Twice an hour: 48 starts, each its own trigger.
        assert_eq!(
            task_times(&Cron::parse("7,9 * * * *").unwrap(), 1)
                .unwrap()
                .0
                .len(),
            48
        );
        assert_eq!(win_arg("a b"), "\"a b\"");
        assert_eq!(win_arg("plain"), "plain");
        assert_eq!(win_arg("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(systemd_word("50%$x"), "\"50%%$$x\"");
    }

    /// A line break or other control character in anything written into a
    /// unit, plist or task file is refused before a file is made, on
    /// every kind of timer.
    #[test]
    fn control_characters_are_refused() {
        let s = |id: &str| Schedule {
            id: id.into(),
            cron: "0 9 * * *".into(),
            prompt: "p".into(),
            project: PathBuf::from("/p"),
            created: 0,
            run: Default::default(),
        };
        let exec = |argv: &[&str], env: &[(&str, &str)]| Exec {
            argv: argv.iter().map(|a| a.to_string()).collect(),
            env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        let bad = [
            (s("ok"), exec(&["cloak", "x\nExecStartPre=/bin/evil"], &[])),
            (s("ok"), exec(&["cloak\r"], &[])),
            (
                s("ok"),
                exec(&["cloak"], &[("CLOAK_CONFIG_DIR", "/a\n[Service]")]),
            ),
            (s("ok"), exec(&["cloak"], &[("A\nB", "v")])),
            (s("ok"), exec(&["cloak"], &[("A=B", "v")])),
            (s("ok"), exec(&["cloak"], &[("", "v")])),
            (s("ok"), exec(&["cloak", "a\u{1b}[2J"], &[])),
            (s("ok"), exec(&["cloak", "a\u{0}b"], &[])),
            (s("ok"), exec(&["cloak", "a\u{85}b"], &[])),
            (s("a\nb"), exec(&["cloak"], &[])),
        ];
        for kind in [Kind::Systemd, Kind::Launchd, Kind::TaskScheduler] {
            let t = Timers {
                kind,
                dir: PathBuf::from("/nowhere"),
                activate: false,
            };
            for (sch, ex) in &bad {
                let e = t.files(sch, ex).unwrap_err();
                assert!(
                    e.contains("nothing was written") || e.contains("won't do"),
                    "{e}"
                );
            }
            // Spaces, quotes, `%`, `$`, `<`, `&` and non-ASCII are fine:
            // they're quoted or escaped.
            let ok = exec(
                &["/Program Files/cloak", "say \"hi\" 50% $x <&> ü"],
                &[("CLOAK_CONFIG_DIR", "/home/a b/ü")],
            );
            assert!(t.files(&s("0a1b"), &ok).is_ok());
        }
    }
}
