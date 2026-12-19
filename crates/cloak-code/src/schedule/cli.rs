//! `cloak code schedule`: add, list, remove, run-now.

use std::path::PathBuf;

use clap::Subcommand;
use cloak_reqwest::safe;

use super::timers::Timers;
use super::{RunFlags, Store};
use crate::permissions::Mode;
use crate::session::ago;

/// `schedule`'s commands.
#[derive(Subcommand)]
// Parsed once per run: its size doesn't matter.
#[allow(clippy::large_enum_variant)]
pub enum Action {
    /// Add one: a cron time and a prompt, run headless in the project by
    /// this system's own timer (never a cloud scheduler).
    #[command(after_help = "Examples:\n  \
        cloak code schedule add \"0 7 * * 1-5\" \"summarize yesterday's commits\"\n  \
        cloak code schedule add @hourly \"check the CI and fix what's red\" --project ~/src/app \
        --allowed-tools 'shell(cargo test*)'\n  \
        cloak code schedule add \"*/30 * * * *\" \"tidy the notes\" --offline --llm ollama\n\n\
        Nothing asks in a scheduled run: what would ask is refused, and the run's record says \
        so. Allow things with [permissions] rules in the project's .cloak/code.toml (or \
        --allowed-tools here).")]
    Add {
        /// When: `MIN HOUR DAY MONTH WEEKDAY` (`0 7 * * 1-5`), or @hourly,
        /// @daily, @weekly, @monthly.
        cron: String,
        /// What to ask.
        prompt: String,
        /// The project to run in (default: this folder).
        #[arg(long, value_name = "DIR")]
        project: Option<PathBuf>,
        /// The model provider.
        #[arg(long, value_name = "PROVIDER")]
        llm: Option<String>,
        /// The model.
        #[arg(short, long)]
        model: Option<String>,
        /// Permission mode: ask, accept-edits, auto, plan (nothing asks
        /// either way: what would is refused).
        #[arg(long, value_parser = parse_mode)]
        mode: Option<Mode>,
        /// Allow these without asking: rules like `shell(cargo test*)`.
        #[arg(long = "allowed-tools", value_name = "RULES")]
        allowed_tools: Vec<String>,
        /// Nothing leaves this machine: a local model only.
        #[arg(long)]
        offline: bool,
        /// Cloud models directly, not through the VPN or Tor (they see
        /// your IP address).
        #[arg(long)]
        direct: bool,
        /// Through Tor.
        #[arg(long)]
        tor: bool,
        /// Through Tor, over the VPN.
        #[arg(long)]
        tor_over_vpn: bool,
        /// Stop after this many model requests (default 50).
        #[arg(long, value_name = "N")]
        max_turns: Option<u64>,
        /// Stop before the cost passes this many US dollars.
        #[arg(long, value_name = "USD")]
        max_cost: Option<f64>,
        /// Stop before more than this many bytes leave (500k, 2M, 1G work
        /// too).
        #[arg(long, value_name = "BYTES", value_parser = crate::cli::parse_bytes)]
        max_egress_bytes: Option<u64>,
        /// A scripted model (tests and demos).
        #[arg(long, value_name = "SCRIPT", hide = true)]
        fake_model: Option<String>,
    },
    /// List them, with each one's last run.
    List,
    /// Remove one: its timer and its records.
    Remove {
        /// Its id (or the start of it).
        id: String,
    },
    /// Run one now, as its timer would (nothing asks).
    RunNow {
        /// Its id (or the start of it).
        id: String,
        /// Run by its timer: print nothing (the run is recorded).
        #[arg(long, hide = true)]
        timer: bool,
    },
}

fn parse_mode(s: &str) -> Result<Mode, String> {
    Mode::parse(s).ok_or_else(|| "expected ask, accept-edits, auto or plan".into())
}

/// Runs `schedule ACTION`; `self_prefix`: the words that run this
/// program again (`["code"]` inside cloak).
pub fn run(action: Action, self_prefix: &[String]) -> Result<(), String> {
    let store = Store::default_store()?;
    match action {
        Action::Add {
            cron,
            prompt,
            project,
            llm,
            model,
            mode,
            allowed_tools,
            offline,
            direct,
            tor,
            tor_over_vpn,
            max_turns,
            max_cost,
            max_egress_bytes,
            fake_model,
        } => {
            let project = match project {
                Some(p) => PathBuf::from(crate::tools::expand_home(&p.to_string_lossy())),
                None => std::env::current_dir().map_err(|e| e.to_string())?,
            };
            let flags = RunFlags {
                llm,
                model,
                mode,
                allowed_tools,
                offline,
                direct,
                tor,
                tor_over_vpn,
                max_turns,
                max_cost,
                max_egress: max_egress_bytes,
                fake_model,
            };
            let s = super::new(&cron, &prompt, &project, flags)?;
            let timers = Timers::here()?;
            let exec = super::exec(&s, self_prefix)?;
            // The timer first: no schedule is kept that nothing runs.
            let said = timers.install(&s, &exec)?;
            if let Err(e) = store.add(&s) {
                timers.remove(&s.id);
                return Err(e);
            }
            println!(
                "Added schedule {} ({}), in {}: a {}.",
                s.id,
                s.cron,
                safe::line(&s.project.display().to_string()),
                timers.kind.name()
            );
            for l in said {
                println!("  {}", safe::line(&l));
            }
            println!(
                "Runs are headless: what would ask is refused. Try it now with `{}schedule \
                 run-now {}`.",
                prefix(self_prefix),
                s.id
            );
        }
        Action::List => {
            let all = store.list();
            if all.is_empty() {
                println!(
                    "No schedules. Add one with `{}schedule add \"0 7 * * *\" \"PROMPT\"`.",
                    prefix(self_prefix)
                );
            }
            for s in all {
                let last = store
                    .runs(&s.id)
                    .pop()
                    .map(|r| {
                        let session = r
                            .session
                            .map(|id| format!(" · session {}", &id[..8.min(id.len())]))
                            .unwrap_or_default();
                        format!("last run {}: {}{session}", ago(r.started), r.outcome)
                    })
                    .unwrap_or_else(|| "not run yet".into());
                let mut how = Vec::new();
                if s.run.offline {
                    how.push("offline".to_string());
                }
                if s.run.direct {
                    how.push("direct".to_string());
                }
                if s.run.tor || s.run.tor_over_vpn {
                    how.push("Tor".to_string());
                }
                if let Some(m) = &s.run.model {
                    how.push(m.clone());
                }
                let how = if how.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", how.join(", "))
                };
                println!(
                    "{}  {:<16}  {}{how}\n          {}\n          {}",
                    s.id,
                    s.cron,
                    safe::line(&s.project.display().to_string()),
                    safe::line(&crate::tools::one_line(&s.prompt, 70)),
                    safe::line(&last)
                );
            }
        }
        Action::Remove { id } => {
            let s = store.find(&id)?;
            let said = Timers::here()?.remove(&s.id);
            store.remove(&s.id)?;
            println!("Removed schedule {} and its timer.", s.id);
            for l in said {
                println!("  {}", safe::line(&l));
            }
        }
        Action::RunNow { id, timer } => {
            let s = store.find(&id)?;
            // The timer files don't say where the project is: its sealed
            // record does.
            std::env::set_current_dir(&s.project)
                .map_err(|e| format!("schedule {}: its project folder: {e}", s.id))?;
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            let rec = rt.block_on(super::run_now(&s, None));
            if !timer {
                let mut err = std::io::stderr();
                use std::io::Write;
                for l in super::refused_help(&rec.refused) {
                    let _ = writeln!(err, "cloak-code: {l}");
                }
                let _ = writeln!(
                    err,
                    "cloak-code: schedule {}: {}{}",
                    s.id,
                    rec.outcome,
                    rec.session
                        .as_ref()
                        .map(|id| format!(" (the session: {}-r {id})", prefix(self_prefix)))
                        .unwrap_or_default()
                );
            }
            if rec.exit_code != 0 {
                std::process::exit(rec.exit_code);
            }
        }
    }
    Ok(())
}

/// `cloak code ` or `cloak-code `, for commands to suggest.
fn prefix(self_prefix: &[String]) -> String {
    if self_prefix.is_empty() {
        "cloak-code ".into()
    } else {
        format!("cloak {} ", self_prefix.join(" "))
    }
}
