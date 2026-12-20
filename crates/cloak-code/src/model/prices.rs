//! What tokens cost: a price table bundled with cloak-code
//! (`prices.toml`, read offline), and the sums for the turn summary, the
//! footer and `/cost`.
//!
//! Only prices taken from a provider's own price page are listed. A model
//! that isn't there, or a price left empty, gives no cost ("≈?"), never a
//! guess.
//!
//! ```
//! use cloak_code::model::Usage;
//! use cloak_code::model::prices;
//!
//! let p = prices::find("anthropic", "claude-opus-5-5").unwrap();
//! let u = Usage { input: 1_000_000, output: 100_000, ..Usage::default() };
//! assert_eq!(p.cost(&u), Some(6.0));
//! assert_eq!(prices::label(p.cost(&u)), "≈$6.00");
//! assert!(prices::find("openai", "some-model").is_none());
//! assert_eq!(prices::label(None), "≈?");
//! ```

use std::sync::OnceLock;

use serde::Deserialize;

use super::Usage;

/// One model's prices, in dollars per million tokens (none: not known).
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Price {
    /// How it's reached: `anthropic` (Anthropic's own API) or `gemini`
    /// (Google's Gemini API).
    pub api: String,
    /// The model id (or its prefix, for dated snapshots).
    pub model: String,
    /// Input tokens.
    pub input: Option<f64>,
    /// Output tokens.
    pub output: Option<f64>,
    /// Tokens written to the prompt cache (5 minutes).
    pub cache_write: Option<f64>,
    /// Tokens read from the prompt cache.
    pub cache_read: Option<f64>,
}

#[derive(Deserialize)]
struct Table {
    price: Vec<Price>,
}

/// The bundled table.
pub fn table() -> &'static [Price] {
    static T: OnceLock<Vec<Price>> = OnceLock::new();
    T.get_or_init(|| {
        toml::from_str::<Table>(include_str!("prices.toml"))
            .map(|t| t.price)
            .unwrap_or_default()
    })
}

/// Whether `model` is `id` or a dated snapshot of it (`id-20260101`,
/// `id@20260101`, `id:latest`). `claude-opus-5-9` isn't
/// `claude-opus-5`.
fn matches(id: &str, model: &str) -> bool {
    let model = model.to_ascii_lowercase();
    let Some(rest) = model.strip_prefix(id) else {
        return false;
    };
    match rest.chars().next() {
        None => true,
        Some('@' | ':') => true,
        Some('-') => rest.len() >= 7 && rest[1..].bytes().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}

/// The prices of `model` reached through `api` (a provider kind:
/// `anthropic`, `openai`, `bedrock`...), if listed. The longest matching
/// id wins (`claude-opus-5-5` over `claude-opus-5`).
pub fn find(api: &str, model: &str) -> Option<&'static Price> {
    table()
        .iter()
        .filter(|p| p.api == api && matches(&p.model, model))
        .max_by_key(|p| p.model.len())
}

impl Price {
    /// What `u` costs, in dollars; none if a price it needs isn't known.
    pub fn cost(&self, u: &Usage) -> Option<f64> {
        let part = |n: u64, p: Option<f64>| -> Option<f64> {
            if n == 0 {
                Some(0.0)
            } else {
                p.map(|p| n as f64 * p / 1_000_000.0)
            }
        };
        Some(
            part(u.input, self.input)?
                + part(u.output, self.output)?
                + part(u.cache_write, self.cache_write)?
                + part(u.cache_read, self.cache_read)?,
        )
    }
}

/// What `u` costs on `model` through `api`, if its prices are known.
pub fn cost(api: &str, model: &str, u: &Usage) -> Option<f64> {
    find(api, model)?.cost(u)
}

/// `≈$0.031`, `≈$1.20`; `≈?` when unknown.
pub fn label(usd: Option<f64>) -> String {
    match usd {
        None => "≈?".into(),
        Some(c) => format!("≈{}", dollars(c)),
    }
}

/// `$0.031`, `$1.20`, `$0.0004`.
pub fn dollars(c: f64) -> String {
    if c >= 1.0 {
        format!("${c:.2}")
    } else if c >= 0.01 {
        format!("${c:.3}")
    } else if c > 0.0 {
        format!("${c:.4}")
    } else {
        "$0".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_parses() {
        assert!(table().len() >= 10, "{}", table().len());
        for p in table() {
            assert!(["anthropic", "gemini"].contains(&p.api.as_str()), "{p:?}");
            assert!(p.input.is_some() && p.output.is_some(), "{p:?}");
        }
    }

    #[test]
    fn lookups() {
        assert_eq!(
            find("anthropic", "claude-opus-5-5").unwrap().input,
            Some(4.0)
        );
        // A snapshot matches its model; a later version doesn't.
        assert_eq!(find("anthropic", "claude-opus-5").unwrap().input, Some(5.0));
        assert!(find("anthropic", "claude-opus-5-9").is_none());
        assert_eq!(
            find("anthropic", "claude-opus-5-5-20261101").unwrap().model,
            "claude-opus-5-5"
        );
        assert_eq!(
            find("anthropic", "CLAUDE-SONNET-5-5").unwrap().input,
            Some(2.0)
        );
        // Another model that starts the same isn't it.
        assert!(find("anthropic", "claude-opus-5x").is_none());
        // Through Bedrock or OpenRouter: their prices, not listed.
        assert!(find("bedrock", "anthropic.claude-opus-5-5").is_none());
        assert!(find("openai-compatible", "anthropic/claude-opus-5-5").is_none());
        // Gemini's own API; Flash-Lite isn't Flash.
        assert_eq!(find("gemini", "gemini-2.5-pro").unwrap().input, Some(1.5));
        assert_eq!(
            find("gemini", "gemini-4-carbon").unwrap().output,
            Some(20.0)
        );
        assert_eq!(
            find("gemini", "gemini-3.1-pro-preview").unwrap().input,
            Some(2.0)
        );
        assert_eq!(
            find("gemini", "gemini-3.5-flash-lite").unwrap().model,
            "gemini-3.5-flash-lite"
        );
        // Shut down: no price.
        assert!(find("gemini", "gemini-3-pro-preview").is_none());
        assert_eq!(
            find("gemini", "gemini-2.5-flash-lite").unwrap().model,
            "gemini-2.5-flash-lite"
        );
        assert_eq!(
            find("gemini", "gemini-2.5-flash").unwrap().output,
            Some(2.5)
        );
        assert!(find("gemini-cli", "gemini-2.5-pro").is_none());
    }

    #[test]
    fn costs() {
        let u = Usage {
            input: 10_000,
            output: 2_000,
            cache_read: 100_000,
            cache_write: 0,
        };
        let c = cost("anthropic", "claude-opus-5-5", &u).unwrap();
        // 0.04 + 0.04 + 0.02
        assert!((c - 0.10).abs() < 1e-9, "{c}");
        assert_eq!(label(Some(c)), "≈$0.100");
        // Haiku 5.5's cache prices aren't listed: unknown when used.
        assert!(cost("anthropic", "claude-haiku-5-5", &u).is_none());
        let plain = Usage { cache_read: 0, ..u };
        assert!(cost("anthropic", "claude-haiku-5-5", &plain).is_some());
        assert_eq!(label(None), "≈?");
        assert_eq!(dollars(0.00042), "$0.0004");
        assert_eq!(dollars(12.345), "$12.35");
        assert_eq!(dollars(0.0), "$0");
    }
}
