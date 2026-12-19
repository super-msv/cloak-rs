//! Skills.
//!
//! A skill is a folder with a `SKILL.md`, or a `NAME.md` file, in the
//! project's `.cloak/skills`, `.agents/skills` or `.claude/skills`, or the
//! user's `~/.config/cloak/skills`, `~/.agents/skills` or
//! `~/.claude/skills`. Its name and description go in the system prompt;
//! its body is loaded when the model asks (the `skill` tool). A project's
//! skill wins over a user's of the same name.
//!
//! Instruction files (`AGENTS.md` and the rest) are in
//! [`crate::instructions`].

use std::path::{Path, PathBuf};

/// A skill.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skill {
    /// Its name.
    pub name: String,
    /// When to use it.
    pub description: String,
    /// Its file.
    pub path: PathBuf,
}

impl Skill {
    /// Its instructions (the file without its front matter).
    pub fn body(&self) -> Result<String, String> {
        let text = std::fs::read_to_string(&self.path)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let (_, body) = front_matter(&text);
        let dir = self.path.parent().unwrap_or(Path::new("."));
        Ok(format!(
            "{}\n\n(This skill's folder: {}; files it mentions are relative to it.)",
            body.trim(),
            dir.display()
        ))
    }
}

/// The `key: value` fields of `---` front matter, and the rest. A YAML
/// list under a key (`- item` lines) becomes one value, comma-separated.
pub(crate) fn front_matter(text: &str) -> (Vec<(String, String)>, &str) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Some(rest) = text.strip_prefix("---") else {
        return (Vec::new(), text);
    };
    let Some(end) = rest.find("\n---") else {
        return (Vec::new(), text);
    };
    let unquote = |v: &str| v.trim().trim_matches('"').trim_matches('\'').to_string();
    let mut fields: Vec<(String, String)> = Vec::new();
    for l in rest[..end].lines() {
        if let Some(item) = l.trim_start().strip_prefix("- ")
            && l.starts_with(char::is_whitespace)
            && let Some((_, v)) = fields.last_mut()
        {
            if !v.is_empty() {
                v.push_str(", ");
            }
            v.push_str(&unquote(item));
        } else if let Some((k, v)) = l.split_once(':')
            && !l.starts_with(char::is_whitespace)
        {
            fields.push((k.trim().to_string(), unquote(v)));
        }
    }
    let body = &rest[end + 4..];
    (fields, body.trim_start_matches(['-', '\n', '\r']))
}

fn read_skill(path: &Path, fallback: &str) -> Option<Skill> {
    let text = std::fs::read_to_string(path).ok()?;
    let (fields, body) = front_matter(&text);
    let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let description = get("description").unwrap_or_else(|| {
        body.lines()
            .map(|l| l.trim().trim_start_matches('#').trim())
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .chars()
            .take(200)
            .collect()
    });
    Some(Skill {
        name: get("name").unwrap_or_else(|| fallback.to_string()),
        description,
        path: path.to_path_buf(),
    })
}

/// The skills in one folder.
pub fn scan(dir: &Path) -> Vec<Skill> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut entries: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let stem = p
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if p.is_dir() {
            let file = p.join("SKILL.md");
            if let Some(s) = read_skill(&file, &stem) {
                out.push(s);
            }
        } else if p.extension().is_some_and(|e| e == "md")
            && let Some(s) = read_skill(&p, &stem)
        {
            out.push(s);
        }
    }
    out
}

/// The folders skills are looked for in, project ones first.
pub fn dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [".cloak/skills", ".agents/skills", ".claude/skills"]
        .iter()
        .map(|d| root.join(d))
        .collect();
    if let Some(c) = cloak_reqwest::envfile::config_dir() {
        dirs.push(c.join("skills"));
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        dirs.push(home.join(".agents/skills"));
        dirs.push(home.join(".claude/skills"));
    }
    dirs
}

/// Every skill, the first of each name winning.
pub fn load(dirs: &[PathBuf]) -> Vec<Skill> {
    let mut out: Vec<Skill> = Vec::new();
    for d in dirs {
        for s in scan(d) {
            if !out.iter().any(|o| o.name == s.name) {
                out.push(s);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_skills() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        std::fs::create_dir_all(a.join("deploy")).unwrap();
        std::fs::write(
            a.join("deploy/SKILL.md"),
            "---\nname: deploy\ndescription: \"How to ship\"\n---\nRun make deploy.\n",
        )
        .unwrap();
        std::fs::write(
            a.join("review.md"),
            "# Review code carefully\nLook at tests.\n",
        )
        .unwrap();
        let b = dir.path().join("b");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("deploy.md"), "other deploy").unwrap();
        let skills = load(&[a, b]);
        assert_eq!(skills.len(), 2);
        assert_eq!(skills[0].name, "deploy");
        assert_eq!(skills[0].description, "How to ship");
        assert!(skills[0].body().unwrap().starts_with("Run make deploy."));
        assert_eq!(skills[1].name, "review");
        assert_eq!(skills[1].description, "Review code carefully");
    }
}
