//! Schedules: a prompt run on a cron time, headless, in a project.
//!
//! ```text
//! cloak code schedule add "0 7 * * 1-5" "summarize yesterday's commits" --project ~/src/app
//! cloak code schedule list
//! cloak code schedule run-now 3f9a1c2e
//! cloak code schedule remove 3f9a1c2e
//! ```
//!
//! Everything stays on this machine: the schedule is kept sealed in
//! cloak's vault (`code/schedules`), and the system's own timer runs it
//! (a systemd user timer, a launchd agent or a Task Scheduler task,
//! written and removed by cloak: see [`timers`]). Never a cloud
//! scheduler. The timer's files name only the schedule's id, not the
//! prompt.
//!
//! A run is `cloak code -p` in the project ([`run_now`]):
//!
//! - nobody is there to answer, so anything that would ask is refused:
//!   only your allow rules (code.toml, "don't ask again" answers, the
//!   schedule's `--allowed-tools` and `--mode`) let a call through, the
//!   project's deny and ask rules hold as always (its allow rules never
//!   count), and the run's record lists what was refused and how to
//!   allow it;
//! - it keeps the route it was added with: `--offline` stays offline,
//!   and it only goes direct if it was added with `--direct`; when the
//!   route isn't there it fails, it never falls back;
//! - it's saved like any session (sealed; `cloak code -r ID` opens it),
//!   and a sealed record of each run (when, how it ended, what was
//!   refused) is kept with the schedule: `schedule list` shows the last;
//! - it has limits: `--max-turns` (default [`DEFAULT_TURNS`]),
//!   `--max-cost`, `--max-egress-bytes`.

pub mod cli;
pub mod cron;
pub mod timers;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use cloak_reqwest::vault;

use crate::permissions::Mode;

/// The most model requests a scheduled run makes unless the schedule
/// says.
pub const DEFAULT_TURNS: u64 = 50;
/// The run records kept per schedule.
pub const KEEP_RUNS: usize = 50;

/// How a schedule's runs go: the model, the route, permissions, limits.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RunFlags {
    /// `--llm`: the provider.
    #[serde(default)]
    pub llm: Option<String>,
    /// `--model`.
    #[serde(default)]
    pub model: Option<String>,
    /// `--mode`: the permission mode (default: code.toml's).
    #[serde(default)]
    pub mode: Option<Mode>,
    /// `--allowed-tools`: allow rules for its runs.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// `--offline`: nothing leaves this machine.
    #[serde(default)]
    pub offline: bool,
    /// `--direct`: cloud models directly (you opted in when adding it).
    #[serde(default)]
    pub direct: bool,
    /// `--tor`.
    #[serde(default)]
    pub tor: bool,
    /// `--tor-over-vpn`.
    #[serde(default)]
    pub tor_over_vpn: bool,
    /// `--max-turns`.
    #[serde(default)]
    pub max_turns: Option<u64>,
    /// `--max-cost`.
    #[serde(default)]
    pub max_cost: Option<f64>,
    /// `--max-egress-bytes`.
    #[serde(default)]
    pub max_egress: Option<u64>,
    /// A scripted model (tests and demos).
    #[serde(default)]
    pub fake_model: Option<String>,
}

/// A schedule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Schedule {
    /// Its id: 8 hex digits.
    pub id: String,
    /// When: a cron time.
    pub cron: String,
    /// What to ask (or a `/command`).
    pub prompt: String,
    /// The project it runs in.
    pub project: PathBuf,
    /// When it was added (Unix seconds).
    pub created: u64,
    /// How its runs go.
    #[serde(default)]
    pub run: RunFlags,
}

/// One run, as recorded.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// When it started (Unix seconds).
    pub started: u64,
    /// How long it took, in seconds.
    pub seconds: u64,
    /// `-p`'s exit code ([`crate::headless::exit`]).
    pub exit_code: i32,
    /// How it ended, for people.
    pub outcome: String,
    /// Its session (`cloak code -r ID`), if one was saved.
    #[serde(default)]
    pub session: Option<String>,
    /// Calls refused because they'd have asked (or a rule denied them):
    /// the tool and why.
    #[serde(default)]
    pub refused: Vec<(String, String)>,
    /// The route it took.
    #[serde(default)]
    pub route: String,
}

/// The schedules and their run records, sealed in the vault.
pub struct Store {
    dir: PathBuf,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.chars().all(|c| c.is_ascii_hexdigit())
}

impl Store {
    /// The store under `settings` (cloak's settings folder):
    /// `code/schedules`.
    pub fn new(settings: &Path) -> Store {
        Store {
            dir: settings.join("code").join("schedules"),
        }
    }

    /// The store in cloak's settings folder.
    pub fn default_store() -> Result<Store, String> {
        let s = cloak_reqwest::envfile::config_dir()
            .ok_or("there's no settings folder (is HOME set?)")?;
        Ok(Store::new(&s))
    }

    fn index(&self) -> PathBuf {
        self.dir.join("index")
    }

    /// Every schedule, oldest first.
    pub fn list(&self) -> Vec<Schedule> {
        vault::read(&self.index())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn write(&self, all: &[Schedule]) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let json = serde_json::to_vec(all).map_err(|e| e.to_string())?;
        vault::write(&self.index(), &json).map_err(|e| format!("saving the schedules: {e}"))
    }

    /// The schedule with this id (or the only one starting so).
    pub fn find(&self, id: &str) -> Result<Schedule, String> {
        let id = id.trim().to_ascii_lowercase();
        let all = self.list();
        let found: Vec<&Schedule> = all.iter().filter(|s| s.id.starts_with(&id)).collect();
        match found[..] {
            [one] => Ok(one.clone()),
            [] => Err(format!(
                "there's no schedule {id} (`cloak code schedule list` shows them)"
            )),
            _ => Err(format!(
                "{id} could be more than one schedule: give more of it"
            )),
        }
    }

    /// Adds one.
    pub fn add(&self, s: &Schedule) -> Result<(), String> {
        let mut all = self.list();
        all.retain(|x| x.id != s.id);
        all.push(s.clone());
        self.write(&all)
    }

    /// Removes one, and its run records. Whether it was there.
    pub fn remove(&self, id: &str) -> Result<bool, String> {
        let mut all = self.list();
        let before = all.len();
        all.retain(|x| x.id != id);
        if all.len() == before {
            return Ok(false);
        }
        self.write(&all)?;
        if valid_id(id) {
            let _ = std::fs::remove_file(self.dir.join(format!("{id}.runs")));
        }
        Ok(true)
    }

    /// A schedule's run records, oldest first.
    pub fn runs(&self, id: &str) -> Vec<Record> {
        if !valid_id(id) {
            return Vec::new();
        }
        vault::read(&self.dir.join(format!("{id}.runs")))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Adds a run record (the last [`KEEP_RUNS`] are kept).
    pub fn record(&self, id: &str, r: &Record) -> Result<(), String> {
        if !valid_id(id) {
            return Err("bad schedule id".into());
        }
        let mut runs = self.runs(id);
        runs.push(r.clone());
        let over = runs.len().saturating_sub(KEEP_RUNS);
        runs.drain(..over);
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let json = serde_json::to_vec(&runs).map_err(|e| e.to_string())?;
        vault::write(&self.dir.join(format!("{id}.runs")), &json)
            .map_err(|e| format!("saving the run's record: {e}"))
    }
}

/// A new schedule's id.
pub fn new_id() -> String {
    format!("{:08x}", rand::random::<u32>())
}

/// A new schedule, checked: the cron time parses, the prompt isn't
/// empty, the project is a folder.
pub fn new(cron: &str, prompt: &str, project: &Path, run: RunFlags) -> Result<Schedule, String> {
    cron::Cron::parse(cron)?;
    if prompt.trim().is_empty() {
        return Err("the prompt is empty".into());
    }
    if run.offline && run.direct {
        return Err("--offline and --direct go different ways: pick one".into());
    }
    let project = project
        .canonicalize()
        .map_err(|e| format!("{}: {e}", project.display()))?;
    if !project.is_dir() {
        return Err(format!("{} isn't a folder", project.display()));
    }
    Ok(Schedule {
        id: new_id(),
        cron: cron.trim().to_string(),
        prompt: prompt.trim().to_string(),
        project,
        created: crate::session::now(),
        run,
    })
}

/// What a timer runs for this schedule: this program (`self_prefix`
/// are the words that run it again, `["code"]` inside cloak), then
/// `schedule run-now ID --timer`.
pub fn exec(s: &Schedule, self_prefix: &[String]) -> Result<timers::Exec, String> {
    let exe = std::env::current_exe().map_err(|e| format!("finding this program: {e}"))?;
    let mut argv = vec![exe.to_string_lossy().into_owned()];
    argv.extend(self_prefix.iter().cloned());
    argv.extend([
        "schedule".into(),
        "run-now".into(),
        s.id.clone(),
        "--timer".into(),
    ]);
    let env = std::env::var("CLOAK_CONFIG_DIR")
        .ok()
        .filter(|d| !d.is_empty())
        .map(|d| vec![("CLOAK_CONFIG_DIR".to_string(), d)])
        .unwrap_or_default();
    Ok(timers::Exec { argv, env })
}

/// The VPN and Tor options a run gets: as with none given on the
/// command line, but for `--tor` and `--tor-over-vpn` as the schedule
/// says. (The VPN's keys are never stored with a schedule: they come
/// from cloak's settings, as for `cloak code`.)
#[derive(clap::Parser)]
struct NetArgs {
    #[command(flatten)]
    vpn: cloak_reqwest::cli::VpnArgs,
    #[command(flatten)]
    tor: cloak_reqwest::cli::TorArgs,
}

/// The session options a run of `s` gets: headless (nobody to ask), in
/// the project, on the schedule's route. `settings`: cloak's settings
/// folder (None: the usual).
pub fn options(s: &Schedule, settings: Option<&Path>) -> Result<crate::setup::Options, String> {
    use clap::Parser;
    let mut args = vec!["schedule".to_string()];
    if s.run.tor {
        args.push("--tor".into());
    }
    if s.run.tor_over_vpn {
        args.push("--tor-over-vpn".into());
    }
    let net = NetArgs::try_parse_from(args).map_err(|e| e.to_string())?;
    let name = format!("⏱ {}", crate::tools::one_line(&s.prompt, 50));
    Ok(crate::setup::Options {
        provider: s.run.llm.clone(),
        model: s.run.model.clone(),
        effort: None,
        mode: s.run.mode,
        direct: s.run.direct,
        vpn: net.vpn,
        tor: net.tor,
        fake_model: s.run.fake_model.clone(),
        no_sandbox: false,
        cwd: s.project.clone(),
        // Nobody to answer: anything that would ask is refused.
        interactive: false,
        resume: crate::setup::Resume::New,
        self_prefix: Vec::new(),
        fork: false,
        name: Some(name),
        ephemeral: false,
        settings: settings.map(Path::to_path_buf),
        add_dirs: Vec::new(),
        flags: crate::flags::Flags {
            allowed_tools: s.run.allowed_tools.clone(),
            offline: s.run.offline,
            ..Default::default()
        },
    })
}

/// Runs a schedule now, as its timer would: headless in its project,
/// the answer printed (as `-p` prints it), then a sealed record of the
/// run kept with it. Returns the record.
pub async fn run_now(s: &Schedule, settings: Option<&Path>) -> Record {
    run_with(s, settings, options(s, settings)).await
}

/// [`run_now`] with these session options (from [`options`], perhaps
/// changed: a test without the sandbox).
pub async fn run_with(
    s: &Schedule,
    settings: Option<&Path>,
    options: Result<crate::setup::Options, String>,
) -> Record {
    let started = crate::session::now();
    let clock = std::time::Instant::now();
    let mut rec = Record {
        started,
        ..Default::default()
    };
    let store_dir = settings
        .map(Path::to_path_buf)
        .or_else(cloak_reqwest::envfile::config_dir);
    let app = match options {
        Ok(o) => crate::setup::build(o).await,
        Err(e) => Err(e),
    };
    match app {
        Err(e) => {
            rec.exit_code = crate::headless::exit::ERROR;
            rec.outcome = format!("didn't start: {e}");
            eprintln!("cloak-code: {}", cloak_reqwest::safe::text(&e));
        }
        Ok(app) => {
            let limits = std::sync::Arc::new(
                crate::limits::Limits::new(
                    Some(s.run.max_turns.unwrap_or(DEFAULT_TURNS)),
                    s.run.max_cost,
                    s.run.max_egress,
                    Default::default(),
                    &app.price_api(),
                )
                .with_settings(crate::limits::CompactSettings::from_config(&app.config)),
            );
            let _ = app.agent.host.limits.set(limits.clone());
            rec.route = app.route.clone();
            let session = app.agent.session.id.clone();
            let ephemeral = app.ephemeral;
            let opts = crate::headless::Options {
                format: Some(crate::headless::Format::Text),
                ..Default::default()
            };
            rec.exit_code = crate::headless::run_with(app, &s.prompt, opts).await;
            rec.session = (!ephemeral).then_some(session);
            rec.refused = limits
                .denials()
                .into_iter()
                .map(|d| {
                    // What it was: the command or the file.
                    let what = ["command", "path", "file_path", "url"]
                        .iter()
                        .find_map(|k| d.tool_input[*k].as_str())
                        .map(|v| format!(" `{}`", crate::tools::one_line(v, 60)))
                        .unwrap_or_default();
                    (format!("{}{what}", d.tool_name), d.reason)
                })
                .collect();
            rec.outcome = outcome(rec.exit_code, rec.refused.len());
        }
    }
    rec.seconds = clock.elapsed().as_secs();
    if let Some(dir) = store_dir
        && let Err(e) = Store::new(&dir).record(&s.id, &rec)
    {
        eprintln!("cloak-code: {}", cloak_reqwest::safe::text(&e));
    }
    rec
}

/// How a run ended, for people.
pub fn outcome(code: i32, refused: usize) -> String {
    use crate::headless::exit;
    match code {
        exit::OK => "done".into(),
        exit::PERMISSION => format!(
            "done, with {refused} call{} refused: {} would have asked, and nobody can answer \
             a scheduled run",
            if refused == 1 { "" } else { "s" },
            if refused == 1 { "it" } else { "they" }
        ),
        exit::MAX_TURNS => "stopped at its turn limit (--max-turns)".into(),
        exit::MAX_COST => "stopped at its cost limit (--max-cost)".into(),
        exit::MAX_EGRESS => "stopped at its egress limit (--max-egress-bytes)".into(),
        exit::MODEL => "failed: the model".into(),
        exit::INTERRUPTED => "interrupted".into(),
        _ => "failed".into(),
    }
}

/// What to tell someone about refused calls: each, and how to allow it.
pub fn refused_help(refused: &[(String, String)]) -> Vec<String> {
    if refused.is_empty() {
        return Vec::new();
    }
    let mut v = vec![format!(
        "Refused {} call{} (a scheduled run can't ask):",
        refused.len(),
        if refused.len() == 1 { "" } else { "s" }
    )];
    v.extend(
        refused
            .iter()
            .map(|(t, why)| format!("  {t}: {}", cloak_reqwest::safe::text(why))),
    );
    v.push(
        "To let one through, add an allow rule to [permissions] in your code.toml (a \
         project's own allow rules don't count), or add the schedule again with \
         --allowed-tools."
            .into(),
    );
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags() -> RunFlags {
        RunFlags {
            offline: true,
            allowed_tools: vec!["read".into()],
            ..Default::default()
        }
    }

    #[test]
    fn schedules_are_checked_and_sealed() {
        let d = tempfile::tempdir().unwrap();
        // SAFETY: tests here set it to the same value.
        unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") };
        assert!(new("0 7 * *", "x", d.path(), RunFlags::default()).is_err());
        assert!(new("0 7 * * *", " ", d.path(), RunFlags::default()).is_err());
        assert!(
            new(
                "0 7 * * *",
                "x",
                d.path(),
                RunFlags {
                    offline: true,
                    direct: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
        let s = new(
            "0 7 * * 1-5",
            "summarize the secret plan",
            d.path(),
            flags(),
        )
        .unwrap();
        assert_eq!(s.id.len(), 8);
        let store = Store::new(&d.path().join("config"));
        store.add(&s).unwrap();
        assert_eq!(store.list(), vec![s.clone()]);
        assert_eq!(store.find(&s.id[..4]).unwrap(), s);
        // Sealed: the prompt isn't on disk in the clear.
        let raw = std::fs::read(d.path().join("config/code/schedules/index")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("secret plan"));
        let r = Record {
            exit_code: 6,
            outcome: outcome(6, 1),
            refused: vec![("shell".into(), "needs approval".into())],
            ..Default::default()
        };
        store.record(&s.id, &r).unwrap();
        assert_eq!(store.runs(&s.id), vec![r]);
        assert!(store.remove(&s.id).unwrap());
        assert!(store.list().is_empty());
        assert!(store.runs(&s.id).is_empty());
        assert!(!store.remove(&s.id).unwrap());
    }

    /// A run is headless, in the project, on the route it was added
    /// with: offline stays offline.
    #[test]
    fn runs_keep_their_route() {
        let d = tempfile::tempdir().unwrap();
        let s = new("@daily", "x", d.path(), flags()).unwrap();
        let o = options(&s, None).unwrap();
        assert!(!o.interactive);
        assert!(o.flags.offline);
        assert!(!o.direct);
        assert_eq!(o.cwd, d.path().canonicalize().unwrap());
        assert_eq!(o.flags.allowed_tools, vec!["read".to_string()]);
        let mut t = s.clone();
        t.run = RunFlags {
            tor: true,
            ..Default::default()
        };
        let o = options(&t, None).unwrap();
        assert!(o.tor.tor && !o.flags.offline);
    }

    /// add, list and remove make and remove the right timer files, in a
    /// temporary folder, never switched on.
    #[test]
    fn timer_files() {
        use timers::{Exec, Kind, Timers};
        let d = tempfile::tempdir().unwrap();
        let s = new("30 7 * * 1-5", "check the deps", d.path(), flags()).unwrap();
        let exec = Exec {
            argv: vec![
                "/usr/bin/cloak".into(),
                "code".into(),
                "schedule".into(),
                "run-now".into(),
                s.id.clone(),
                "--timer".into(),
            ],
            env: vec![("CLOAK_CONFIG_DIR".into(), "/home/me/.config/cloak".into())],
        };
        for kind in [Kind::Systemd, Kind::Launchd, Kind::TaskScheduler] {
            let t = Timers {
                kind,
                dir: d.path().join(format!("{kind:?}")),
                activate: false,
            };
            let said = t.install(&s, &exec).unwrap();
            assert!(said.iter().any(|l| l.contains("not switched on")));
            let paths = t.paths(&s.id);
            for p in &paths {
                assert!(p.exists(), "{kind:?}: {}", p.display());
            }
            let text = |p: &PathBuf| {
                let b = std::fs::read(p).unwrap();
                if kind == Kind::TaskScheduler {
                    assert_eq!(&b[..2], &[0xff, 0xfe]);
                    let u: Vec<u16> = b[2..]
                        .chunks(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16(&u).unwrap()
                } else {
                    String::from_utf8(b).unwrap()
                }
            };
            let all: String = paths.iter().map(text).collect();
            // The prompt never goes into a timer's files.
            assert!(!all.contains("check the deps"), "{kind:?}");
            assert!(all.contains(&s.id));
            match kind {
                Kind::Systemd => {
                    let timer = text(&paths[0]);
                    assert!(timer.contains("OnCalendar=Mon,Tue,Wed,Thu,Fri *-*-* 07:30:00\n"));
                    assert!(timer.contains("WantedBy=timers.target"));
                    let service = text(&paths[1]);
                    assert!(service.contains(&format!(
                        "ExecStart=\"/usr/bin/cloak\" \"code\" \"schedule\" \"run-now\" \"{}\" \
                         \"--timer\"\n",
                        s.id
                    )));
                    assert!(
                        service.contains("Environment=\"CLOAK_CONFIG_DIR=/home/me/.config/cloak\"")
                    );
                    assert!(service.contains("StandardOutput=null"));
                    assert_eq!(
                        t.install_commands(&s)[1],
                        vec![
                            "systemctl".to_string(),
                            "--user".into(),
                            "enable".into(),
                            "--now".into(),
                            format!("cloak-code-{}.timer", s.id)
                        ]
                    );
                }
                Kind::Launchd => {
                    assert!(all.contains(&format!("<string>local.cloak.code.{}</string>", s.id)));
                    assert!(all.contains(
                        "<dict><key>Minute</key><integer>30</integer><key>Hour</key>\
                         <integer>7</integer><key>Weekday</key><integer>1</integer></dict>"
                    ));
                    assert_eq!(all.matches("<key>Weekday</key>").count(), 5);
                    assert!(all.contains("<string>--timer</string>"));
                    assert_eq!(t.install_commands(&s)[0][..2], ["launchctl", "load"]);
                }
                Kind::TaskScheduler => {
                    assert!(all.contains("<StartBoundary>2000-01-01T07:30:00</StartBoundary>"));
                    assert!(all.contains(
                        "<DaysOfWeek><Monday/><Tuesday/><Wednesday/><Thursday/><Friday/>\
                         </DaysOfWeek>"
                    ));
                    assert!(all.contains(&format!(
                        "<Arguments>code schedule run-now {} --timer</Arguments>",
                        s.id
                    )));
                    assert_eq!(
                        t.install_commands(&s)[0][..4],
                        [
                            "schtasks".to_string(),
                            "/Create".into(),
                            "/TN".into(),
                            format!("cloak-code\\{}", s.id)
                        ]
                    );
                }
            }
            let said = t.remove(&s.id);
            assert_eq!(said.len(), paths.len());
            for p in &paths {
                assert!(!p.exists());
            }
        }
    }
}
