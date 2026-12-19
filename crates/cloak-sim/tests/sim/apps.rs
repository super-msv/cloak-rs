//! Per-app routing (Linux): the system VPN's real policy (cloak-vpn's
//! `daemon::compile` and `Policy::route`), with apps added and removed the
//! way `cloak-vpn app` does (`apps::resolve`, `Runtime::change`, which
//! hashes the binary), over real files that are renamed, copied, updated
//! in place and swapped for other programs, some of them flatpaks known
//! by their id, with the VPN paused now and then.
//!
//! After every step, for every binary on disk and a few hosts:
//!
//! - `per_app_rules_hold`: a process that is a blocked app (its path, its
//!   bytes or its flatpak id) never gets out, paused or not; and a
//!   connection only ever goes direct by an explicit opt-in: a direct
//!   app's very binary (its path or id, and the bytes it had when opted
//!   in), the config's direct host rule, or a pause of the VPN;
//! - `apps_round_trip`: the runtime changes (as kept across restarts) and
//!   the apps as `[[app]]` config sections read back the same.

use std::path::{Path, PathBuf};

use cloak_policy::{AppConfig, Owner, Route, Subject};
use cloak_vpn::config::Config;
use cloak_vpn::control::Request;
use cloak_vpn::daemon::{self, Runtime};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// A program on disk.
#[derive(Clone, Debug)]
struct Binary {
    path: PathBuf,
    /// The flatpak it is, if any.
    flatpak: Option<String>,
}

fn fail<T>(name: &str, seed: u64, step: usize, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}, step {step}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0xa995_0001);
    let dir = std::env::temp_dir().join(format!("cloak-sim-apps-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let result = scenario(seed, &mut rng, &dir);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn scenario(seed: u64, rng: &mut StdRng, dir: &Path) -> Result<String, String> {
    let default = ["vpn", "ch", "block"][rng.random_range(0..3)];
    let host_rule = rng.random_bool(0.5);
    let text = format!(
        "default = \"{default}\"\n[profiles.vpn]\n[profiles.ch]\n{}",
        if host_rule {
            "[[rule]]\nname = \"bank\"\nhosts = [\"bank.test\"]\nroute = \"direct\"\n"
        } else {
            ""
        }
    );
    let config = Config::parse(&text)?;
    // Every version of every binary has a length of its own, so a changed
    // file is always a different one to the hash cache.
    let mut version = 0usize;
    fn write(version: &mut usize, path: &Path, who: usize) -> Result<(), String> {
        *version += 1;
        let body = format!("binary {who} v{version} {}", "x".repeat(*version));
        std::fs::write(path, body).map_err(|e| e.to_string())
    }
    let mut bins: Vec<Binary> = Vec::new();
    for i in 0..rng.random_range(3..6) {
        let path = dir.join(format!("app{i}"));
        write(&mut version, &path, i)?;
        bins.push(Binary {
            path,
            flatpak: rng.random_bool(0.3).then(|| format!("org.sim.App{i}")),
        });
    }
    let mut runtime = Runtime::default();
    let mut paused = false;
    let mut trace = vec![text.clone()];

    for step in 0..rng.random_range(10..40) {
        let i = rng.random_range(0..bins.len());
        match rng.random_range(0..9) {
            0..=2 => {
                let route = ["block", "direct", "ch", "vpn"][rng.random_range(0..4)];
                let by_id = bins[i].flatpak.is_some() && rng.random_bool(0.5);
                let arg = if by_id {
                    format!("flatpak:{}", bins[i].flatpak.as_ref().unwrap())
                } else {
                    bins[i].path.to_string_lossy().into_owned()
                };
                let mut app = cloak_vpn::apps::resolve(&arg, route)?;
                // Names as a person would give them, sometimes the same as
                // another app's (which then changes that one).
                app.name = format!("app{}", rng.random_range(0..bins.len()));
                trace.push(format!("add {arg} as {} → {route}", app.name));
                runtime.change(&config, Request::App { app })?;
            }
            3 => {
                if let Some(a) = runtime.apps.first().cloned() {
                    trace.push(format!("remove {}", a.name));
                    runtime.change(&config, Request::AppRemove { name: a.name })?;
                }
            }
            4 => {
                // Renamed (moved): the same bytes, elsewhere.
                let to = dir.join(format!("renamed{step}"));
                std::fs::rename(&bins[i].path, &to).map_err(|e| e.to_string())?;
                trace.push(format!(
                    "rename {} → {}",
                    bins[i].path.display(),
                    to.display()
                ));
                bins[i].path = to;
            }
            5 => {
                // Copied: a new binary with the same bytes.
                let to = dir.join(format!("copy{step}"));
                std::fs::copy(&bins[i].path, &to).map_err(|e| e.to_string())?;
                trace.push(format!(
                    "copy {} → {}",
                    bins[i].path.display(),
                    to.display()
                ));
                bins.push(Binary {
                    path: to,
                    flatpak: None,
                });
            }
            6 => {
                // Updated in place.
                trace.push(format!("update {}", bins[i].path.display()));
                write(&mut version, &bins[i].path, i)?;
            }
            7 => {
                // Another program put in its place.
                let j = rng.random_range(0..bins.len());
                let bytes = std::fs::read(&bins[j].path).map_err(|e| e.to_string())?;
                if bytes != std::fs::read(&bins[i].path).unwrap_or_default() {
                    trace.push(format!(
                        "swap {} for {}'s bytes",
                        bins[i].path.display(),
                        bins[j].path.display()
                    ));
                    let tmp = dir.join(format!("swap{step}"));
                    std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
                    // A changed file to the hash cache: one more byte.
                    version += 1;
                    let mut f = std::fs::OpenOptions::new()
                        .append(true)
                        .open(&tmp)
                        .map_err(|e| e.to_string())?;
                    std::io::Write::write_all(&mut f, &vec![b'\n'; version])
                        .map_err(|e| e.to_string())?;
                    std::fs::rename(&tmp, &bins[i].path).map_err(|e| e.to_string())?;
                }
            }
            _ => {
                paused = !paused;
                trace.push(format!("paused {paused}"));
            }
        }

        // Kept across restarts, and as config sections: the same.
        let json = serde_json::to_string(&runtime).map_err(|e| e.to_string())?;
        let back: Runtime = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        if back.apps != runtime.apps {
            return fail("apps_round_trip", seed, step, trace.join("\n"));
        }
        let mut table = toml::Table::new();
        table.insert(
            "app".into(),
            toml::Value::try_from(&runtime.apps).map_err(|e| e.to_string())?,
        );
        // No apps: no sections (an empty `app = []` can't follow a table).
        let sections = if runtime.apps.is_empty() {
            String::new()
        } else {
            toml::to_string(&table).map_err(|e| e.to_string())?
        };
        let reread = Config::parse(&format!("{text}{sections}"))
            .map_err(|e| format!("apps as config: {e}\n{sections}"))?;
        if reread.apps != runtime.apps {
            return fail(
                "apps_round_trip",
                seed,
                step,
                format!("{sections}\n{}", trace.join("\n")),
            );
        }

        let policy = daemon::compile(&config, &runtime)?;
        for b in &bins {
            let exe = b.path.to_string_lossy().into_owned();
            let hash = cloak_vpn::apps::file_hash(&b.path).map_err(|e| e.to_string())?;
            let owner = Owner {
                uid: 1000,
                pid: Some(4242),
                exe: Some(exe.clone()),
                // What the daemon looks up: remembered hashes.
                sha256: cloak_vpn::apps::exe_hash(None, Some(&exe)),
                app_id: b.flatpak.as_ref().map(|f| format!("flatpak:{f}")),
                ..Default::default()
            };
            let id = owner.app_id.clone();
            for host in ["example.com", "bank.test"] {
                let subject = Subject {
                    host: Some(host.into()),
                    port: 443,
                    owner: Some(owner.clone()),
                    ..Default::default()
                };
                let (route, reason) = policy.route(&subject, paused);
                let is = |a: &AppConfig| {
                    a.path.as_deref() == Some(exe.as_str())
                        || (a.id.is_some() && a.id == id)
                        || a.sha256.as_deref() == Some(hash.as_str())
                };
                let blocked = runtime.apps.iter().any(|a| a.route == "block" && is(a));
                if blocked && route != Route::Block {
                    return fail(
                        "per_app_rules_hold",
                        seed,
                        step,
                        format!(
                            "{exe} ({host}) is a blocked app but went {route:?} ({reason})\n{}",
                            trace.join("\n")
                        ),
                    );
                }
                if route == Route::Direct {
                    let opted_in = runtime.apps.iter().any(|a| {
                        a.route == "direct"
                            && (a.path.as_deref() == Some(exe.as_str())
                                || (a.id.is_some() && a.id == id))
                            && a.sha256.as_deref().is_none_or(|h| h == hash)
                    });
                    let by_rule = host_rule && host == "bank.test";
                    if !(opted_in || by_rule || (paused && reason == "VPN paused")) {
                        return fail(
                            "per_app_rules_hold",
                            seed,
                            step,
                            format!(
                                "{exe} ({host}) went direct without opting in ({reason})\n{}",
                                trace.join("\n")
                            ),
                        );
                    }
                }
            }
        }
    }
    Ok(trace.join("\n"))
}
