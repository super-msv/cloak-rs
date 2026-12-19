//! Where "don't ask again" and `/permissions` keep rules beyond the
//! session: this project's sealed in cloak's vault, yours in your
//! `code.toml`.
//!
//! A project's rules are kept for you, not in the project: one encrypted
//! file per project folder (`code/approvals/HASH` in the settings
//! folder, named by a hash of the folder's path), so nothing lands in a
//! file the repository could carry, commit or ship to someone else. Only
//! you, on this machine, with your vault's key, can read it.
//!
//! They're kept for the repository as well as its folder: the file
//! records the repository's first commit and its `origin`
//! ([`repo_identity`]), and rules saved for one repository don't apply to
//! a different one, or a fork, cloned to the same place later.
//!
//! Your own rules go in `[permissions]` of `code.toml`, edited in place:
//! the rest of the file (comments, order) is left as it was.

use std::path::{Path, PathBuf};

use cloak_reqwest::vault;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::permissions::{List, Rule, Rules, Scope};

/// One project's rules, as sealed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lists {
    /// The project's folder (to tell projects apart if a hash clashed).
    pub root: String,
    /// The repository's identity when they were saved ([`repo_identity`]):
    /// another repository in the same folder doesn't get them.
    pub repo: String,
    /// Allowed.
    pub allow: Vec<String>,
    /// Always asked about.
    pub ask: Vec<String>,
    /// Denied.
    pub deny: Vec<String>,
}

impl Lists {
    fn list_mut(&mut self, list: List) -> &mut Vec<String> {
        match list {
            List::Allow => &mut self.allow,
            List::Ask => &mut self.ask,
            List::Deny => &mut self.deny,
        }
    }

    /// As rules, marked [`Scope::Project`].
    pub fn rules(&self) -> Result<Rules, String> {
        let mut r = Rules::lists(&self.allow, &self.ask, &self.deny)?;
        r.mark(Scope::Project);
        Ok(r)
    }
}

/// The places rules are kept for one session's project.
#[derive(Clone, Debug)]
pub struct Store {
    /// The sealed project files' folder (`code/approvals`).
    dir: PathBuf,
    /// The project.
    root: PathBuf,
    /// Your `code.toml` (none: no settings folder).
    user: Option<PathBuf>,
    /// The repository's identity, found once.
    repo: std::sync::OnceLock<String>,
}

/// A repository's identity: its first commit(s) and its `origin` URL, or
/// empty when `root` isn't in a git repository with commits. Read with
/// [`crate::worktree::git`], which runs nothing the repository names.
pub fn repo_identity(root: &Path) -> String {
    // Hardened like every git cloak-code runs (see [`crate::worktree::git`]).
    let out = crate::worktree::git(root)
        .args(["rev-list", "--max-parents=0", "HEAD"])
        .stderr(std::process::Stdio::null())
        .output();
    let Some(out) = out.ok().filter(|o| o.status.success()) else {
        return String::new();
    };
    let mut roots: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::to_string)
        .collect();
    roots.sort();
    // A fork has the same first commit: where it came from tells them
    // apart (a clone of the same repository from elsewhere counts as
    // another; its rules ask again).
    let origin = crate::worktree::git(root)
        .args(["config", "--get", "remote.origin.url"])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let mut id = roots.join(",");
    if !origin.is_empty() {
        id.push_str(&format!(" from {origin}"));
    }
    id
}

impl Store {
    /// For the project at `root`: sealed files in `vault_dir/approvals`,
    /// your rules in `user`.
    pub fn new(vault_dir: &Path, root: &Path, user: Option<PathBuf>) -> Store {
        Store {
            dir: vault_dir.join("approvals"),
            root: root.to_path_buf(),
            user,
            repo: std::sync::OnceLock::new(),
        }
    }

    /// The repository's identity ([`repo_identity`]).
    fn repo(&self) -> &str {
        self.repo.get_or_init(|| repo_identity(&self.root))
    }

    /// The sealed file for this project.
    pub fn project_file(&self) -> PathBuf {
        let key = self.root.to_string_lossy();
        let hash = vault::hex(&Sha256::digest(key.as_bytes()));
        self.dir.join(&hash[..32])
    }

    /// This project's rules (none yet: empty).
    pub fn project(&self) -> Result<Lists, String> {
        let path = self.project_file();
        let text = match vault::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Lists::default()),
            Err(e) => return Err(format!("this project's rules: {e}")),
        };
        let lists: Lists = serde_json::from_str(&text)
            .map_err(|e| format!("this project's rules ({}): {e}", path.display()))?;
        // Another project's, or another repository's in this folder.
        if lists.root != self.root.to_string_lossy() || lists.repo != self.repo() {
            return Ok(Lists::default());
        }
        Ok(lists)
    }

    /// Adds (`add`) or removes `rule` in `list` where `scope` keeps it.
    /// The session scope keeps nothing here; the repo's file isn't
    /// written by cloak-code.
    pub fn save(&self, scope: Scope, list: List, rule: &Rule, add: bool) -> Result<(), String> {
        let text = rule.to_string();
        match scope {
            Scope::Session => Ok(()),
            Scope::Repo => {
                Err("the project's .cloak/code.toml is the repository's: edit it by hand".into())
            }
            Scope::Project => {
                let mut lists = self.project()?;
                lists.root = self.root.to_string_lossy().into_owned();
                lists.repo = self.repo().to_string();
                let v = lists.list_mut(list);
                v.retain(|r| *r != text);
                if add {
                    v.push(text);
                }
                let json = serde_json::to_vec_pretty(&lists).map_err(|e| e.to_string())?;
                vault::write(&self.project_file(), &json)
                    .map_err(|e| format!("saving this project's rules in the vault: {e}"))
            }
            Scope::User => {
                let path = self
                    .user
                    .as_ref()
                    .ok_or("there's no settings folder for code.toml (is HOME set?)")?;
                let before = crate::config::read_user_file(path)?.unwrap_or_default();
                let after = edit_list(&before, list.name(), &text, add)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                if after != before {
                    crate::config::write_user_file(path, &after)?;
                }
                Ok(())
            }
        }
    }
}

/// The rules a session starts with, each marked with where it came from:
/// `config`'s (your `code.toml` with the project's `.cloak/code.toml`
/// on top; those only in the project's file are [`Scope::Repo`]), and
/// this project's sealed ones.
pub fn session_rules(
    config: &crate::config::RulesConfig,
    yours: &crate::config::RulesConfig,
    project: &Lists,
) -> Result<Rules, String> {
    let mut rules = Rules::lists(&config.allow, &config.ask, &config.deny)?;
    let mine = Rules::lists(&yours.allow, &yours.ask, &yours.deny)?;
    for list in List::ALL {
        for r in rules.list(list).clone() {
            let scope = if mine.list(list).contains(&r) {
                Scope::User
            } else {
                Scope::Repo
            };
            rules.scopes.insert((list, r), scope);
        }
    }
    for (list, r, _) in project.rules()?.entries() {
        if !rules.list(list).contains(&r) {
            rules.add(list, r, Scope::Project);
        }
    }
    Ok(rules)
}

/// `text` (a `code.toml`) with `rule` added to (or removed from)
/// `[permissions] LIST`, the rest left as it is.
pub fn edit_list(text: &str, list: &str, rule: &str, add: bool) -> Result<String, String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let current: Vec<String> = table
        .get("permissions")
        .and_then(|p| p.get(list))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut wanted = current.clone();
    wanted.retain(|r| r != rule);
    if add {
        wanted.push(rule.to_string());
    }
    if wanted == current {
        return Ok(text.to_string());
    }
    let items: Vec<String> = wanted
        .iter()
        .map(|r| toml::Value::String(r.clone()).to_string())
        .collect();
    let line = format!("{list} = [{}]", items.join(", "));

    let lines: Vec<&str> = text.lines().collect();
    let header = lines.iter().position(|l| {
        let t = l.trim();
        t == "[permissions]"
            || t.starts_with("[permissions]") && t[13..].trim_start().starts_with('#')
    });
    let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    match header {
        None => {
            if table.contains_key("permissions") {
                return Err(
                    "`permissions` isn't written as a [permissions] table here: add the rule by hand"
                        .into(),
                );
            }
            if out.last().is_some_and(|l| !l.trim().is_empty()) {
                out.push(String::new());
            }
            out.push("[permissions]".into());
            out.push(line);
        }
        Some(h) => {
            // The section: up to the next table header (outside values
            // that span lines).
            let mut depth = 0i32;
            let mut found: Option<(usize, usize)> = None;
            let mut i = h + 1;
            let mut start: Option<usize> = None;
            while i < lines.len() {
                let l = lines[i];
                let t = l.trim_start();
                if depth == 0 && t.starts_with('[') {
                    break;
                }
                if depth == 0
                    && let Some(rest) = t.strip_prefix(list)
                    && rest.trim_start().starts_with('=')
                {
                    start = Some(i);
                }
                depth += brackets(l);
                if let Some(s) = start
                    && depth <= 0
                {
                    found = Some((s, i));
                    start = None;
                    depth = 0;
                }
                i += 1;
            }
            match found {
                Some((s, e)) => {
                    out.splice(s..=e, [line]);
                }
                None => out.insert(h + 1, line),
            }
        }
    }
    let mut result = out.join("\n");
    result.push('\n');
    // Check: it still parses, and the list is what we meant.
    let check: toml::Table = toml::from_str(&result).map_err(|e| e.to_string())?;
    let got: Vec<String> = check
        .get("permissions")
        .and_then(|p| p.get(list))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if got != wanted {
        return Err(format!(
            "couldn't update [permissions] {list} safely: add `{rule}` by hand"
        ));
    }
    Ok(result)
}

/// Opening minus closing brackets on a line, outside strings and
/// comments.
fn brackets(line: &str) -> i32 {
    let mut n = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in line.chars() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' && q == '"' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '#' => break,
                '[' => n += 1,
                ']' => n -= 1,
                _ => {}
            },
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_code_toml_in_place() {
        let text = "# my settings\nprovider = \"ollama\"\n\n[permissions]\n# keep this\nallow = [\n  \"shell(ls*)\", # listing\n]\ndeny = [\"shell(rm*)\"]\n\n[sandbox]\nenabled = true\n";
        let out = edit_list(text, "allow", "shell(git status*)", true).unwrap();
        assert!(out.contains("# my settings") && out.contains("# keep this"));
        assert!(
            out.contains("allow = [\"shell(ls*)\", \"shell(git status*)\"]"),
            "{out}"
        );
        assert!(out.contains("[sandbox]\nenabled = true"));
        let out = edit_list(&out, "ask", "shell(git push*)", true).unwrap();
        assert!(
            out.contains("[permissions]\nask = [\"shell(git push*)\"]"),
            "{out}"
        );
        let out = edit_list(&out, "deny", "shell(rm*)", false).unwrap();
        assert!(out.contains("deny = []"), "{out}");
        // Unchanged when there's nothing to do.
        assert_eq!(edit_list(&out, "deny", "shell(rm*)", false).unwrap(), out);
        // No [permissions] yet; no file yet.
        let out = edit_list("provider = \"x\"\n", "allow", "read", true).unwrap();
        assert_eq!(
            out,
            "provider = \"x\"\n\n[permissions]\nallow = [\"read\"]\n"
        );
        assert_eq!(
            edit_list("", "allow", "read", true).unwrap(),
            "[permissions]\nallow = [\"read\"]\n"
        );
        // Quotes in a rule survive.
        let out = edit_list("", "allow", "shell(echo \"hi\"*)", true).unwrap();
        let t: toml::Table = toml::from_str(&out).unwrap();
        assert_eq!(
            t["permissions"]["allow"][0].as_str(),
            Some("shell(echo \"hi\"*)")
        );
        // An inline table is left alone.
        assert!(edit_list("permissions = { allow = [] }\n", "allow", "read", true).is_err());
    }

    #[test]
    fn project_rules_are_sealed_and_per_project() {
        // SAFETY: tests here don't touch the keychain.
        unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") };
        let d = tempfile::tempdir().unwrap();
        let vault_dir = d.path().join("code");
        let user = d.path().join("code.toml");
        let a = Store::new(&vault_dir, Path::new("/w/project-a"), Some(user.clone()));
        let b = Store::new(&vault_dir, Path::new("/w/project-b"), Some(user.clone()));
        let rule = Rule::parse("shell(make deploy*)").unwrap();
        a.save(Scope::Project, List::Allow, &rule, true).unwrap();
        a.save(
            Scope::Project,
            List::Ask,
            &Rule::parse("web").unwrap(),
            true,
        )
        .unwrap();
        // Sealed: the rule's text isn't on disk in the clear.
        let raw = std::fs::read(a.project_file()).unwrap();
        assert!(vault::is_sealed(&raw));
        assert!(!String::from_utf8_lossy(&raw).contains("make deploy"));
        // Read back; another project doesn't see it.
        let got = a.project().unwrap();
        assert_eq!(got.allow, ["shell(make deploy*)"]);
        assert_eq!(got.ask, ["web"]);
        let rules = got.rules().unwrap();
        assert_eq!(rules.scope(List::Allow, &rule), Scope::Project);
        assert!(b.project().unwrap().allow.is_empty());
        // Nothing in the project folder, nothing in code.toml.
        assert!(!user.exists());
        a.save(Scope::Project, List::Allow, &rule, false).unwrap();
        assert!(a.project().unwrap().allow.is_empty());
        // Yours: code.toml.
        a.save(Scope::User, List::Allow, &rule, true).unwrap();
        // Encrypted in the vault, as your other settings.
        assert!(vault::is_sealed(&std::fs::read(&user).unwrap()));
        let t = crate::config::read_user_file(&user).unwrap().unwrap();
        assert!(t.contains("allow = [\"shell(make deploy*)\"]"), "{t}");
        assert!(a.save(Scope::Repo, List::Deny, &rule, true).is_err());
    }

    /// A different repository cloned to the same folder doesn't inherit
    /// the rules saved for the one that was there.
    #[test]
    fn project_rules_are_per_repository() {
        // SAFETY: tests here don't touch the keychain.
        unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") };
        let git = |dir: &Path, args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("proj");
        std::fs::create_dir_all(&root).unwrap();
        if !git(&root, &["init", "-q"]) {
            return; // no git here
        }
        assert!(git(&root, &["commit", "-q", "--allow-empty", "-m", "a"]));
        let vault_dir = d.path().join("code");
        let rule = Rule::parse("shell(make deploy*)").unwrap();
        let store = Store::new(&vault_dir, &root, None);
        store
            .save(Scope::Project, List::Allow, &rule, true)
            .unwrap();
        assert!(!store.repo().is_empty());
        assert_eq!(
            Store::new(&vault_dir, &root, None)
                .project()
                .unwrap()
                .allow
                .len(),
            1
        );
        // Another repository in the same place.
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        assert!(git(&root, &["init", "-q"]));
        assert!(git(
            &root,
            &["commit", "-q", "--allow-empty", "-m", "other"]
        ));
        assert!(
            Store::new(&vault_dir, &root, None)
                .project()
                .unwrap()
                .allow
                .is_empty()
        );
        // A fork (the same first commit, from elsewhere) doesn't either.
        assert!(git(
            &root,
            &["remote", "add", "origin", "https://example.com/a/x"]
        ));
        let store = Store::new(&vault_dir, &root, None);
        store
            .save(Scope::Project, List::Allow, &rule, true)
            .unwrap();
        assert!(git(
            &root,
            &["remote", "set-url", "origin", "https://example.com/fork/x"]
        ));
        assert!(
            Store::new(&vault_dir, &root, None)
                .project()
                .unwrap()
                .allow
                .is_empty()
        );
        assert!(git(
            &root,
            &["remote", "set-url", "origin", "https://example.com/a/x"]
        ));
        assert_eq!(
            Store::new(&vault_dir, &root, None)
                .project()
                .unwrap()
                .allow
                .len(),
            1
        );
    }
}
