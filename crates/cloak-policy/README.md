# cloak-policy

Deciding what happens to connections: rules that route them by host,
program, user, systemd unit, address or port, and DNS blocklists (ads,
trackers, malware, whole companies) in the hosts-file and Adblock formats.

It is shared by `cloak run` and the system-wide VPN of
[cloak](https://github.com/super-msv/cloak-rs), where the rules are the
`[[rule]]` tables of `vpn.toml`. Finding which process owns a connection is
up to the caller.

```sh
cargo add cloak-policy
```

```rust
use std::sync::Arc;
use cloak_policy::{Blocklist, Filter, Route, Rule, RuleConfig, Subject};

// A rule, as a `[[rule]]` table would give it.
let config = RuleConfig {
    hosts: vec!["mybank.example".into()],
    route: "direct".into(),
    ..Default::default()
};
let rule = Rule::compile(0, &config).unwrap();
let subject = Subject { host: Some("www.mybank.example".into()), port: 443, ..Default::default() };
assert!(rule.matches(&subject));
assert_eq!(rule.route, Route::Direct);

// A blocklist from a list's text, with one host allowed back.
let mut lists = Blocklist::default();
lists.add("ads", "0.0.0.0 ads.example\n||tracker.example^\n");
let filter = Filter::new(Arc::new(lists), &["ok.tracker.example".into()], &[]);
assert_eq!(filter.check("x.ads.example").as_deref(), Some("ads"));
assert_eq!(filter.check("ok.tracker.example"), None);
```

[`blocklist::load`](https://docs.rs/cloak-policy/latest/cloak_policy/blocklist/fn.load.html)
downloads and caches the built-in lists
([`PRESETS`](https://docs.rs/cloak-policy/latest/cloak_policy/blocklist/constant.PRESETS.html))
or your own.

## Features

| Feature | What it adds |
|---|---|
| `cli` | `BlockArgs`: the `--block`, `--block-host`, `--allow-host` and `--list-blocklists` options, for clap |

## More

- [API documentation](https://docs.rs/cloak-policy/latest/cloak_policy/)
- [Rules and blocklists in the system VPN](https://github.com/super-msv/cloak-rs/blob/main/docs/system-vpn.md)
- [cloak](https://github.com/super-msv/cloak-rs)

License: MIT.
