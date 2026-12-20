//! The prompt's history, one per project, kept encrypted in cloak's vault
//! (`code/history/HASH`, the hash of the project's folder) like sessions.

use std::path::{Path, PathBuf};

use cloak_reqwest::vault;
use sha2::{Digest, Sha256};

/// Most entries kept.
const KEEP: usize = 1000;

/// A project's history file.
pub struct History {
    path: PathBuf,
}

impl History {
    /// The history of `project`, in the folder `dir` (`code/history`).
    pub fn new(dir: &Path, project: &Path) -> History {
        let hash = Sha256::digest(project.to_string_lossy().as_bytes());
        let name: String = hash.iter().take(12).map(|b| format!("{b:02x}")).collect();
        History {
            path: dir.join(name),
        }
    }

    /// The entries, oldest first (none if there's no file yet or it can't
    /// be read).
    pub fn load(&self) -> Vec<String> {
        vault::read(&self.path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Saves the newest `KEEP` entries.
    pub fn save(&self, entries: &[String]) -> Result<(), String> {
        let from = entries.len().saturating_sub(KEEP);
        let json = serde_json::to_vec(&entries[from..]).map_err(|e| e.to_string())?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        vault::write(&self.path, &json).map_err(|e| format!("saving the prompt history: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_project_and_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let a = History::new(dir.path(), Path::new("/proj/a"));
        let b = History::new(dir.path(), Path::new("/proj/b"));
        assert!(a.load().is_empty());
        a.save(&["fix the secret build".into(), "two".into()])
            .unwrap();
        assert_eq!(a.load(), vec!["fix the secret build", "two"]);
        assert!(b.load().is_empty());
        let raw = std::fs::read(&a.path).unwrap();
        assert!(vault::is_sealed(&raw) && !String::from_utf8_lossy(&raw).contains("secret"));
        let many: Vec<String> = (0..1500).map(|i| i.to_string()).collect();
        a.save(&many).unwrap();
        let back = a.load();
        assert_eq!(back.len(), KEEP);
        assert_eq!(back[0], "500");
    }
}
