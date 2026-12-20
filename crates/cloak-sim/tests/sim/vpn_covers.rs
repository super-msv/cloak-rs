//! When cloak-code may count on the system-wide VPN: random daemon states
//! (kill switch on or off, paused, the default route a profile, `direct`
//! or `block`, profiles up or failing, rules sending some hosts directly)
//! and random connections through them.
//!
//! Checked every seed:
//!
//! - `system_vpn_counts_only_when_it_covers`: whenever
//!   `cloak_vpn::notice::covers` says the VPN covers this machine (what
//!   cloak-code relies on to run commands and CLI agents its sandbox can't
//!   hold), every connection, whatever rule it matches, leaves through a
//!   connected VPN profile or not at all; and a state where every
//!   connection does, with the kill switch on, is counted.

use cloak_vpn::notice::covers;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;

const NAME: &str = "system_vpn_counts_only_when_it_covers";

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{NAME}: seed {seed}: {what}"))
}

#[derive(Clone, Debug, PartialEq)]
enum Route {
    Profile(String),
    Direct,
    Block,
}

impl Route {
    fn name(&self) -> String {
        match self {
            Route::Profile(p) => p.clone(),
            Route::Direct => "direct".into(),
            Route::Block => "block".into(),
        }
    }
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut trace = Vec::new();
    let mut counted = 0;
    for round in 0..300 {
        let mut profiles: Vec<(String, bool)> = Vec::new();
        for n in ["vpn", "ch", "work"] {
            if rng.random_bool(0.7) {
                profiles.push((n.to_string(), rng.random_bool(0.8)));
            }
        }
        let route = |rng: &mut StdRng| match rng.random_range(0..6) {
            0 => Route::Direct,
            1 => Route::Block,
            2 => Route::Profile("missing".into()),
            _ => Route::Profile(["vpn", "ch", "work"][rng.random_range(0..3)].into()),
        };
        let default = route(&mut rng);
        let rules: Vec<Route> = (0..rng.random_range(0..4))
            .map(|_| route(&mut rng))
            .collect();
        let kill_switch = rng.random_bool(0.8);
        let paused = rng.random_bool(0.15);
        let data = json!({
            "kill_switch": kill_switch,
            "vpn_paused": if paused { json!("for 5m") } else { json!(null) },
            "default": default.name(),
            "rules": rules.len(),
            "direct_rules": rules.iter().filter(|r| **r == Route::Direct).count(),
            "profiles": profiles.iter().map(|(n, up)| json!({
                "name": n,
                "error": if *up { json!(null) } else { json!("handshake failed") },
            })).collect::<Vec<_>>(),
        });
        // Where each connection goes: a rule it matches, else the default.
        // Paused, everything goes directly; a profile that's down or
        // missing holds it only with the kill switch.
        let leaves_in_vpn = |r: &Route| -> bool {
            if paused {
                return false;
            }
            match r {
                Route::Block => true,
                Route::Direct => false,
                Route::Profile(p) => kill_switch || profiles.iter().any(|(n, up)| n == p && *up),
            }
        };
        let every: Vec<&Route> = rules.iter().chain([&default]).collect();
        let says = covers(&data);
        if says {
            counted += 1;
            for _ in 0..20 {
                let r = every[rng.random_range(0..every.len())];
                if !leaves_in_vpn(r) {
                    return fail(
                        seed,
                        format!("round {round}: counted, but {r:?} leaves directly: {data}"),
                    );
                }
            }
            if !kill_switch {
                return fail(
                    seed,
                    format!("round {round}: counted without the kill switch: {data}"),
                );
            }
        }
        // The plain case is counted: kill switch on, a connected profile
        // as the default, no direct rules, not paused.
        let plain = kill_switch
            && !paused
            && matches!(&default, Route::Profile(p) if profiles.iter().any(|(n, up)| n == p && *up))
            && !rules.contains(&Route::Direct);
        if plain && !says {
            return fail(
                seed,
                format!("round {round}: a VPN that covers everything isn't counted: {data}"),
            );
        }
    }
    trace.push(format!("{counted} of 300 counted"));
    Ok(trace.join("\n"))
}
