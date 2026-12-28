//! What fills the model's context window, part by part (for `/context`):
//! cloak-code's own instructions, your instruction files (each with why
//! it's loaded), cloak's memory, the skills' descriptions, the tools
//! (cloak's and the MCP servers'), and the conversation.
//!
//! The parts are measured in characters and shared out over the context's
//! size ([`Agent::context_tokens`]): the provider's own count after a
//! reply, an estimate before. So they always add up to it.

use crate::agent::Agent;
use crate::model::{Message, ToolSpec};

/// A part of the context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// cloak-code's own instructions and the environment.
    System,
    /// Instruction files (`AGENTS.md`, `CLAUDE.md`, yours).
    Instructions,
    /// cloak's encrypted memory, as it's put in the prompt.
    Memory,
    /// The skills' names and descriptions.
    Skills,
    /// cloak-code's and cloak-agents' tools.
    Tools,
    /// The MCP servers' tools.
    McpTools,
    /// The conversation so far.
    Messages,
}

impl Part {
    /// Every part, in the order shown.
    pub const ALL: [Part; 7] = [
        Part::System,
        Part::Instructions,
        Part::Memory,
        Part::Skills,
        Part::Tools,
        Part::McpTools,
        Part::Messages,
    ];

    /// Its name for a person.
    pub fn label(self) -> &'static str {
        match self {
            Part::System => "system prompt",
            Part::Instructions => "instruction files",
            Part::Memory => "memory",
            Part::Skills => "skills",
            Part::Tools => "tools",
            Part::McpTools => "MCP tools",
            Part::Messages => "messages",
        }
    }
}

/// The context, part by part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Breakdown {
    /// Tokens in each part (all of [`Part::ALL`], in that order).
    pub parts: Vec<(Part, u64)>,
    /// Each instruction file and its tokens.
    pub files: Vec<(String, u64)>,
    /// Why each instruction file is loaded: (path, as in `files`; why).
    pub why: Vec<(String, String)>,
    /// Instruction files loaded since the start, with a tool result or a
    /// message (their tokens are in the messages): (path, why).
    pub later: Vec<(String, String)>,
    /// Tokens in all (the parts add up to it).
    pub total: u64,
    /// The model's window.
    pub window: u64,
    /// The total is the provider's count (else an estimate).
    pub measured: bool,
}

impl Breakdown {
    /// Tokens left in the window.
    pub fn free(&self) -> u64 {
        self.window.saturating_sub(self.total)
    }

    /// How full the window is, 0 to 1.
    pub fn fraction(&self) -> f64 {
        self.total as f64 / self.window.max(1) as f64
    }

    /// One part's tokens.
    pub fn get(&self, part: Part) -> u64 {
        self.parts
            .iter()
            .find(|(p, _)| *p == part)
            .map_or(0, |(_, n)| *n)
    }
}

/// The system prompt's sections, in characters: (base, skills, memory,
/// the instruction files' heading, instruction files with their names).
fn split_system(system: &str) -> (usize, usize, usize, usize, Vec<(String, usize)>) {
    const INSTR: &str = "\n# Instructions from ";
    const HEAD: &str = "\n# Instruction files\n";
    const MEM: &str = "\n# Memory\n";
    let first_instr = system.find(INSTR).unwrap_or(system.len());
    let head_at = system[..first_instr].find(HEAD).unwrap_or(first_instr);
    let mem_at = system[..head_at].find(MEM).unwrap_or(head_at);
    let skills = match system[..mem_at].find("\n# Skills\n") {
        Some(i) => mem_at - i,
        None => 0,
    };
    let mut files = Vec::new();
    let rest = &system[first_instr..];
    let starts: Vec<usize> = rest.match_indices(INSTR).map(|(i, _)| i).collect();
    for (k, &s) in starts.iter().enumerate() {
        let end = starts.get(k + 1).copied().unwrap_or(rest.len());
        let section = &rest[s..end];
        let name = section[INSTR.len()..]
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        files.push((name, section.len()));
    }
    (
        mem_at - skills,
        skills,
        head_at - mem_at,
        first_instr - head_at,
        files,
    )
}

/// The breakdown of this system prompt, these tools and messages, shared
/// out over `total` tokens (`measured`: the provider counted them).
pub fn breakdown(
    system: &str,
    specs: &[ToolSpec],
    messages: &[Message],
    total: u64,
    measured: bool,
    window: u64,
) -> Breakdown {
    let (base, skills, memory, head, files) = split_system(system);
    let (mut tools, mut mcp) = (0usize, 0usize);
    for s in specs {
        let n = json_len(s) + 1;
        if s.name.starts_with("mcp__") {
            mcp += n;
        } else {
            tools += n;
        }
    }
    let msgs: usize = messages.iter().map(|m| m.approx_len() + 1).sum();
    let instr: usize = head + files.iter().map(|(_, n)| n).sum::<usize>();
    let chars = [base, instr, memory, skills, tools, mcp, msgs];
    let all: usize = chars.iter().sum::<usize>().max(1);
    let share = |n: usize| (n as u128 * total as u128 / all as u128) as u64;
    let mut parts: Vec<(Part, u64)> = Part::ALL
        .iter()
        .zip(chars)
        .map(|(p, n)| (*p, share(n)))
        .collect();
    // What rounding left goes to the biggest part.
    let given: u64 = parts.iter().map(|(_, n)| n).sum();
    if let Some(big) = parts.iter_mut().max_by_key(|(_, n)| *n) {
        big.1 += total - given;
    }
    Breakdown {
        parts,
        files: files.into_iter().map(|(f, n)| (f, share(n))).collect(),
        why: Vec::new(),
        later: Vec::new(),
        total,
        window,
        measured,
    }
}

/// The length of `v`'s JSON.
fn json_len<T: serde::Serialize>(v: &T) -> usize {
    serde_json::to_string(v).map_or(0, |s| s.len())
}

impl Agent {
    /// What fills the context now, part by part (they add up to
    /// [`Agent::context_tokens`]).
    pub fn context_breakdown(&self) -> Breakdown {
        let mut b = breakdown(
            &self.system,
            &self.specs,
            &self.session.messages,
            self.context_tokens(),
            self.session.context > 0,
            self.window,
        );
        let i = self.host.instructions.lock().unwrap();
        let root = i.root().to_path_buf();
        let show = |p: &std::path::Path| crate::instructions::show(&root, p);
        for l in &i.start {
            let mut why = format!("{}, {}", l.scope.name(), l.why.describe());
            if !l.imports.is_empty() {
                let names: Vec<String> = l.imports.iter().map(|(p, _)| show(p)).collect();
                why.push_str(&format!("; imports {}", names.join(", ")));
            }
            // Named as people read them: relative to the project.
            let full = l.path.display().to_string();
            let name = show(&l.path);
            for f in b.files.iter_mut().filter(|(f, _)| *f == full) {
                f.0 = name.clone();
            }
            b.why.push((name, why));
        }
        for l in &i.later {
            b.later.push((show(&l.path), l.why.describe()));
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::estimate as estimated;
    use crate::model::{Block, Role};
    use serde_json::json;

    fn system() -> String {
        let skills = vec![crate::skills::Skill {
            name: "deploy".into(),
            description: "ship it to production".into(),
            path: "/x/SKILL.md".into(),
        }];
        let instr = vec![
            ("/p/AGENTS.md".into(), "Use tabs. ".repeat(50)),
            ("/p/CLAUDE.md".into(), "Be brief.".to_string()),
        ];
        crate::prompt::build(&crate::prompt::Parts {
            root: std::path::Path::new("/p"),
            os: "linux",
            sandbox: "full",
            confined: true,
            instructions: &instr,
            skills: &skills,
            secrets: &[],
            git: true,
            memory: Some("\n# Memory\nSaved so far:\n- the user likes tabs\n"),
        })
    }

    fn specs() -> Vec<ToolSpec> {
        let spec = |n: &str| ToolSpec {
            name: n.into(),
            description: "does a thing ".repeat(20),
            schema: json!({"type": "object"}),
        };
        vec![spec("read"), spec("shell"), spec("mcp__github__issues")]
    }

    fn messages() -> Vec<Message> {
        vec![Message {
            role: Role::User,
            content: vec![Block::Text {
                text: "hello there ".repeat(100),
            }],
        }]
    }

    #[test]
    fn parts_add_up_to_the_estimate() {
        let (s, t, m) = (system(), specs(), messages());
        let total = estimated(&s, &t, &m);
        let b = breakdown(&s, &t, &m, total, false, 100_000);
        let sum: u64 = b.parts.iter().map(|(_, n)| n).sum();
        assert_eq!(sum, total);
        assert_eq!(b.parts.len(), Part::ALL.len());
        for p in Part::ALL {
            assert!(b.get(p) > 0, "{p:?} is empty");
        }
        // The files, by name, and bigger for the bigger one.
        assert_eq!(b.files.len(), 2);
        assert_eq!(b.files[0].0, "/p/AGENTS.md");
        assert!(b.files[0].1 > b.files[1].1);
        assert!(b.get(Part::Instructions) >= b.files[0].1 + b.files[1].1);
        assert_eq!(b.free(), 100_000 - total);
    }

    #[test]
    fn measured_totals_are_shared_out() {
        let (s, t, m) = (system(), specs(), messages());
        let b = breakdown(&s, &t, &m, 12_345, true, 200_000);
        assert_eq!(b.parts.iter().map(|(_, n)| n).sum::<u64>(), 12_345);
        assert!(b.measured);
        // Without instructions or skills, those parts are empty.
        let bare = crate::prompt::build(&crate::prompt::Parts {
            root: std::path::Path::new("/p"),
            os: "linux",
            sandbox: "full",
            confined: true,
            instructions: &[],
            skills: &[],
            secrets: &[],
            git: false,
            memory: None,
        });
        let b = breakdown(&bare, &[], &[], 1000, false, 2000);
        assert_eq!(b.get(Part::Instructions), 0);
        assert_eq!(b.get(Part::Skills), 0);
        assert_eq!(b.get(Part::System), 1000);
        assert!((b.fraction() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn character_shares_match_the_estimate_within_one_percent() {
        let (s, t, m) = (system(), specs(), messages());
        let whole = estimated(&s, &t, &m) as f64;
        let (base, skills, memory, head, files) = split_system(&s);
        let instr: usize = head + memory + files.iter().map(|(_, n)| n).sum::<usize>();
        let tools: usize = t
            .iter()
            .map(|x| serde_json::to_string(x).unwrap().len() + 1)
            .sum();
        let msgs: usize = m
            .iter()
            .map(|x| serde_json::to_string(x).unwrap().len() + 1)
            .sum();
        let parts = (base + skills + instr + tools + msgs) as f64 / 4.0;
        assert!((parts - whole).abs() / whole < 0.01, "{parts} vs {whole}");
    }
}
