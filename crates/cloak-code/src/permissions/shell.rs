//! Shell commands as the rules see them: every simple command in a line,
//! each normalised to the program that really runs and its arguments.
//!
//! A line is split into simple commands ([`super::simple_commands`]:
//! `;`, `&&`, `||`, `|`, `&`, newlines, subshells, and what runs inside
//! `$(...)`, backticks and `<(...)`). Each is then read into words (quotes
//! and backslashes removed, redirections set aside) and normalised:
//!
//! - reserved words in front go (`if`, `then`, `while`, `do`, `!`, `{`,
//!   `time`...), and so do leading assignments (`X=1 cmd`);
//! - wrappers that run the rest as a command are unwrapped: `command`,
//!   `builtin`, `exec`, `env`, `nice`, `nohup`, `setsid`, `timeout`,
//!   `stdbuf`, `ionice`, `sudo`, `doas`, `xargs`, with their options;
//! - the program is its base name (`/usr/bin/git` is `git`);
//! - git's global options (`-C DIR`, `-c k=v`, `--git-dir`...) and
//!   cargo's `+toolchain` don't change the subcommand: `git -C . push` is
//!   `git push`;
//! - `sh -c '...'`, `bash -c`, `eval` and `env -S` have their text read as
//!   commands too, and `find -exec` its command.
//!
//! What can't be read with confidence makes the line *opaque*
//! (`Parsed::opaque`): a shell or `eval` running text, `source`, an
//! alias or function defined inline, `case`, a here-document, `$'...'`
//! quoting, a program named by an expansion or a pattern (`$CMD`,
//! `${X}`, `g*t`), a subcommand that comes from one (`git $X`), quotes or
//! parentheses that don't balance. Opaque commands are never covered by
//! an allow rule with a `*`, and while you have deny or ask rules for
//! commands, they ask (see [`super::explain`]). Deny and ask rules match
//! conservatively: the raw text of the line and of each part, the
//! normalised form, and, after a wrapper or in an opaque part, every
//! tail of the words.

use super::{segments, shell_words, simple_commands};

#[cfg(test)]
mod tests;

/// One simple command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Simple {
    /// As written.
    pub raw: String,
    /// What runs: the program (its base name) and its arguments, quotes
    /// removed, wrappers, assignments and reserved words in front left
    /// out. Empty when the part runs nothing (`fi`, `done`).
    pub argv: Vec<String>,
    /// Files its redirections write: `>`, `>>`, `>|`, `&>`, `<>`, `N>`.
    pub writes: Vec<String>,
    /// Further ways to read it, for deny and ask rules: each tail of its
    /// words after a wrapper or a program that runs others, or in a part
    /// that couldn't be read with confidence.
    pub tails: Vec<Vec<String>>,
    /// The wrappers it was unwrapped from, in order (`sudo`, `env`...).
    pub wrappers: Vec<String>,
}

impl Simple {
    /// The normalised command as one line: `git push origin`.
    pub fn line(&self) -> String {
        self.argv.join(" ")
    }

    /// Its program, if it runs one.
    pub fn program(&self) -> Option<&str> {
        self.argv.first().map(String::as_str)
    }
}

/// A whole line, read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// Every simple command, those in substitutions and in `sh -c` text
    /// included.
    pub commands: Vec<Simple>,
    /// Why it can't be read with confidence, if it can't (the first
    /// reason found).
    pub opaque: Option<String>,
}

impl Parsed {
    fn opaque(&mut self, why: &str) {
        if self.opaque.is_none() {
            self.opaque = Some(why.to_string());
        }
    }

    /// Every way a deny or ask rule may see the line: the raw parts, the
    /// normalised commands and their tails.
    pub fn candidates(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut add = |s: String| {
            let s = s.trim().to_string();
            if !s.is_empty() && !out.contains(&s) {
                out.push(s);
            }
        };
        for c in &self.commands {
            add(c.raw.clone());
            add(c.line());
            for t in &c.tails {
                add(t.join(" "));
            }
        }
        out
    }
}

/// Reads `line`.
pub fn parse(line: &str) -> Parsed {
    let mut p = Parsed::default();
    parse_into(line, 0, &mut p);
    p
}

fn parse_into(line: &str, depth: usize, p: &mut Parsed) {
    if depth > 4 {
        p.opaque("it nests commands in commands too deeply");
        return;
    }
    if defines_function(line) {
        p.opaque("it defines a function");
    }
    let parts = match simple_commands(line) {
        Some(v) => v,
        None => {
            p.opaque("its quotes or parentheses don't balance");
            segments(line).into_iter().map(|(s, _)| s).collect()
        }
    };
    for raw in parts {
        let raw = raw.trim().to_string();
        if raw.is_empty() {
            continue;
        }
        let words = match words(&raw) {
            Ok(w) => w,
            Err(why) => {
                p.opaque(why);
                // Read it plainly anyway, every tail a candidate.
                let plain: Vec<Word> = shell_words(&raw)
                    .into_iter()
                    .map(|t| Word {
                        text: t,
                        ..Word::default()
                    })
                    .collect();
                let mut s = Simple {
                    raw: raw.clone(),
                    ..Simple::default()
                };
                s.tails = tails(&plain, 0);
                p.commands.push(s);
                continue;
            }
        };
        normalise(raw, words, depth, p);
    }
}

/// `name() {`, `name ()`, or `function name`, outside quotes: a function
/// defined inline (it could stand in for any command).
fn defines_function(line: &str) -> bool {
    // The line with quoted text blanked out.
    let mut plain = String::new();
    let mut quote: Option<char> = None;
    let mut esc = false;
    for c in line.chars() {
        if esc {
            esc = false;
            plain.push('_');
            continue;
        }
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => plain.push('_'),
            None if c == '\\' => esc = true,
            None if c == '\'' || c == '"' => quote = Some(c),
            None => plain.push(c),
        }
    }
    let chars: Vec<char> = plain.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c != '(' {
            continue;
        }
        let after = chars[i + 1..].iter().find(|c| !c.is_whitespace());
        let before = chars[..i].iter().rev().find(|c| !c.is_whitespace());
        if after == Some(&')') && before.is_some_and(|b| b.is_alphanumeric() || "_-.:".contains(*b))
        {
            return true;
        }
    }
    plain
        .split(|c: char| c.is_whitespace() || ";&|(){}".contains(c))
        .any(|w| w == "function")
}

/// One word of a simple command.
#[derive(Clone, Debug, Default)]
struct Word {
    /// With quotes and escapes removed (substitutions kept as written).
    text: String,
    /// It holds an expansion: `$X`, `${X}`, `$(...)`, backticks.
    expands: bool,
    /// An unquoted pattern character (`*`, `?`, `[`).
    glob: bool,
    /// An unquoted `{` in a word that isn't just `{` (brace expansion).
    brace: bool,
    /// It was quoted somewhere.
    quoted: bool,
    /// A redirection's target: its operator (`>`, `>>`, `<`...).
    redirect: Option<&'static str>,
}

impl Word {
    /// Whether it's a redirection's target that gets written.
    fn written(&self) -> bool {
        match self.redirect {
            Some(">" | ">>" | ">|" | "&>" | "&>>" | "<>") => true,
            // `>&2` duplicates a descriptor; `>&file` writes the file.
            Some(">&") => !(self.text == "-" || self.text.chars().all(|c| c.is_ascii_digit())),
            _ => false,
        }
    }
}

/// The words of one simple command. Err: why it can't be read.
fn words(s: &str) -> Result<Vec<Word>, &'static str> {
    let chars: Vec<char> = s.chars().collect();
    let mut out: Vec<Word> = Vec::new();
    let mut cur = Word::default();
    let mut started = false;
    // The operator a word is the target of, waiting for it.
    let mut pending: Option<&'static str> = None;
    let mut quote: Option<char> = None;
    let mut i = 0;
    let finish = |cur: &mut Word,
                  started: &mut bool,
                  pending: &mut Option<&'static str>,
                  out: &mut Vec<Word>| {
        if *started {
            let mut w = std::mem::take(cur);
            if let Some(op) = pending.take() {
                w.redirect = Some(op);
            }
            out.push(w);
        }
        *started = false;
    };
    // Copies a `$(...)` or `${...}` (from its `$`) as it is.
    let copy_group = |chars: &[char], i: usize, open: char, close: char| -> Option<usize> {
        let mut depth = 0;
        let mut q: Option<char> = None;
        let mut j = i + 1;
        while j < chars.len() {
            let c = chars[j];
            match q {
                Some('\'') if c == '\'' => q = None,
                Some('\'') => {}
                Some(_) if c == '\\' => j += 1,
                Some(qq) if c == qq => q = None,
                Some(_) => {}
                None => {
                    if c == '\\' {
                        j += 1;
                    } else if c == '\'' || c == '"' || c == '`' {
                        q = Some(c);
                    } else if c == open {
                        depth += 1;
                    } else if c == close {
                        depth -= 1;
                        if depth == 0 {
                            return Some(j);
                        }
                    }
                }
            }
            j += 1;
        }
        None
    };
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    cur.text.push(c);
                }
                i += 1;
                continue;
            }
            Some(_) => {
                match c {
                    '"' => quote = None,
                    '\\' if matches!(next, Some('$' | '`' | '"' | '\\')) => {
                        cur.text.push(next.unwrap_or_default());
                        i += 1;
                    }
                    '\\' if next == Some('\n') => i += 1,
                    '$' if next == Some('(') || next == Some('{') => {
                        let (o, cl) = if next == Some('(') {
                            ('(', ')')
                        } else {
                            ('{', '}')
                        };
                        let end =
                            copy_group(&chars, i, o, cl).ok_or("a substitution isn't closed")?;
                        cur.text.extend(&chars[i..=end]);
                        cur.expands = true;
                        i = end;
                    }
                    '$' if next
                        .is_some_and(|n| n.is_ascii_alphanumeric() || "_@*#?$!-".contains(n)) =>
                    {
                        cur.text.push(c);
                        cur.expands = true;
                    }
                    '`' => {
                        let end = (i + 1..chars.len())
                            .find(|&j| chars[j] == '`' && chars[j - 1] != '\\')
                            .ok_or("a backtick isn't closed")?;
                        cur.text.extend(&chars[i..=end]);
                        cur.expands = true;
                        i = end;
                    }
                    c => cur.text.push(c),
                }
                i += 1;
                continue;
            }
            None => {}
        }
        // Outside quotes.
        if c.is_whitespace() {
            finish(&mut cur, &mut started, &mut pending, &mut out);
            i += 1;
            continue;
        }
        // A redirection, anywhere outside quotes (`echo hi>f` writes f);
        // digits right before it name a descriptor (`2>`).
        if c == '<' || c == '>' || (c == '&' && next == Some('>')) {
            if (c == '<' || c == '>') && next == Some('(') {
                // `<(...)`: a file name, as a word.
                let end = copy_group(&chars, i, '(', ')').ok_or("a substitution isn't closed")?;
                cur.text.extend(&chars[i..=end]);
                cur.expands = true;
                started = true;
                i = end + 1;
                continue;
            }
            let fd = started && !cur.quoted && cur.text.chars().all(|d| d.is_ascii_digit());
            if started && !fd {
                finish(&mut cur, &mut started, &mut pending, &mut out);
            }
            let rest: String = chars[i..].iter().take(3).collect();
            let (op, len) = [
                ("<<<", 3),
                ("&>>", 3),
                ("<<", 2),
                ("<>", 2),
                ("<&", 2),
                (">>", 2),
                (">|", 2),
                (">&", 2),
                ("&>", 2),
                ("<", 1),
                (">", 1),
            ]
            .into_iter()
            .find(|(o, _)| rest.starts_with(o))
            .unwrap_or((">", 1));
            if op == "<<" {
                return Err("it uses a here-document");
            }
            // The descriptor's digits before it aren't a word.
            cur = Word::default();
            started = false;
            pending = Some(op);
            i += len;
            continue;
        }
        match c {
            '\\' => {
                match next {
                    Some('\n') => {}
                    Some(n) => {
                        cur.text.push(n);
                        cur.quoted = true;
                        started = true;
                    }
                    None => {}
                }
                i += 2;
                continue;
            }
            '\'' | '"' => {
                quote = Some(c);
                cur.quoted = true;
                started = true;
            }
            '$' if next == Some('\'') => return Err("it uses $'...' quoting"),
            '$' if next == Some('"') => {
                // `$"..."`: a translated string, read as a quoted one.
                quote = Some('"');
                cur.quoted = true;
                started = true;
                i += 2;
                continue;
            }
            '$' if next == Some('(') || next == Some('{') => {
                let (o, cl) = if next == Some('(') {
                    ('(', ')')
                } else {
                    ('{', '}')
                };
                let end = copy_group(&chars, i, o, cl).ok_or("a substitution isn't closed")?;
                cur.text.extend(&chars[i..=end]);
                cur.expands = true;
                started = true;
                i = end + 1;
                continue;
            }
            '$' => {
                if next.is_some_and(|n| n.is_ascii_alphanumeric() || "_@*#?$!-".contains(n)) {
                    cur.expands = true;
                }
                cur.text.push(c);
                started = true;
            }
            '`' => {
                let end = (i + 1..chars.len())
                    .find(|&j| chars[j] == '`' && chars[j - 1] != '\\')
                    .ok_or("a backtick isn't closed")?;
                cur.text.extend(&chars[i..=end]);
                cur.expands = true;
                started = true;
                i = end + 1;
                continue;
            }
            '*' | '?' | '[' => {
                cur.glob = true;
                cur.text.push(c);
                started = true;
            }
            '{' => {
                cur.brace = true;
                cur.text.push(c);
                started = true;
            }
            c => {
                cur.text.push(c);
                started = true;
            }
        }
        i += 1;
    }
    if quote.is_some() {
        return Err("its quotes don't balance");
    }
    finish(&mut cur, &mut started, &mut pending, &mut out);
    for w in &mut out {
        if w.text == "{" && !w.quoted {
            w.brace = false;
        }
    }
    Ok(out)
}

/// `NAME=value` (or `NAME+=value`) with a name a shell takes.
fn is_assignment(w: &Word) -> bool {
    let Some(eq) = w.text.find('=') else {
        return false;
    };
    let name = w.text[..eq].strip_suffix('+').unwrap_or(&w.text[..eq]);
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The base name of a program: `/usr/bin/git` is `git`.
fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Every tail of `words` from `from` on, normalised (base name, git's
/// options), as candidates for deny and ask rules.
fn tails(words: &[Word], from: usize) -> Vec<Vec<String>> {
    (from..words.len())
        .map(|k| {
            let texts: Vec<String> = words[k..].iter().map(|w| w.text.clone()).collect();
            program_args(texts)
        })
        .filter(|t| !t.is_empty())
        .collect()
}

/// A program and its arguments with the program as its base name, git's
/// global options and cargo's `+toolchain` left out.
fn program_args(mut argv: Vec<String>) -> Vec<String> {
    if let Some(p) = argv.first_mut() {
        *p = base(p).to_string();
    }
    match argv.first().map(String::as_str) {
        Some("git") => {
            let rest = git_subcommand(&argv[1..]);
            std::iter::once("git".to_string()).chain(rest).collect()
        }
        Some("cargo") if argv.get(1).is_some_and(|a| a.starts_with('+')) => {
            argv.remove(1);
            argv
        }
        _ => argv,
    }
}

/// git's arguments without its global options (`-C DIR`, `-c k=v`,
/// `--git-dir=X`, `--no-pager`...): the subcommand first.
fn git_subcommand(args: &[String]) -> Vec<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(
            a,
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--config-env"
                | "--exec-path"
                | "--list-cmds"
                | "--attr-source"
        ) && !a.contains('=')
        {
            // `--exec-path` alone prints the path; with a value it's
            // `--exec-path=X`. The others take the next word.
            i += if a == "--exec-path" { 1 } else { 2 };
        } else if a.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    args[i.min(args.len())..].to_vec()
}

/// Normalises one simple command's `words` (read from `raw`) and adds it
/// to `p`, with what runs inside it.
fn normalise(raw: String, words: Vec<Word>, depth: usize, p: &mut Parsed) {
    let mut writes = Vec::new();
    let mut w: Vec<Word> = Vec::new();
    for word in words {
        if word.written() {
            writes.push(word.text);
        } else if word.redirect.is_none() {
            w.push(word);
        }
    }
    let mut s = Simple {
        raw,
        writes,
        ..Simple::default()
    };
    let mut i = 0;
    // Reserved words and assignments in front.
    while let Some(word) = w.get(i) {
        let t = word.text.as_str();
        if word.quoted {
            if is_assignment(word) {
                i += 1;
                continue;
            }
            break;
        }
        match t {
            "!" | "{" | "}" | "(" | ")" | "if" | "then" | "elif" | "else" | "fi" | "do"
            | "done" | "while" | "until" | "esac" | "coproc" => i += 1,
            "time" => {
                i += 1;
                if w.get(i).is_some_and(|x| x.text == "-p") {
                    i += 1;
                }
            }
            // `for x in a b`, `select`: no command in that part.
            "for" | "select" => {
                i = w.len();
                break;
            }
            "case" => {
                p.opaque("it uses case");
                s.tails = tails(&w, 0);
                p.commands.push(s);
                return;
            }
            "function" => {
                p.opaque("it defines a function");
                i += 1;
            }
            _ if is_assignment(word) => i += 1,
            _ => break,
        }
    }
    // Wrappers that run the rest.
    let mut wrapped_at: Option<usize> = None;
    while let Some(word) = w.get(i) {
        if word.expands || word.glob || word.brace {
            p.opaque("its program comes from an expansion or a pattern");
            wrapped_at.get_or_insert(i);
            break;
        }
        let prog = base(&word.text).to_string();
        let opt = |k: usize| w.get(k).map(|x| x.text.as_str()).unwrap_or("");
        let start = i;
        match prog.as_str() {
            "command" => {
                i += 1;
                while matches!(opt(i), "-p" | "-v" | "-V" | "--") {
                    i += 1;
                }
            }
            "builtin" | "nohup" => i += 1,
            "exec" => {
                i += 1;
                loop {
                    match opt(i) {
                        "-c" | "-l" | "-cl" | "-lc" => i += 1,
                        "-a" => i += 2,
                        "--" => {
                            i += 1;
                            break;
                        }
                        _ => break,
                    }
                }
            }
            "setsid" => {
                i += 1;
                while opt(i).starts_with('-') {
                    i += 1;
                }
            }
            "env" => {
                i += 1;
                loop {
                    let o = opt(i);
                    match o {
                        "-i" | "-0" | "-v" | "--ignore-environment" | "--null" | "--debug" => {
                            i += 1
                        }
                        "-u" | "--unset" | "-C" | "--chdir" => i += 2,
                        "--" => {
                            i += 1;
                            break;
                        }
                        "-S" | "--split-string" => {
                            p.opaque("it runs text as a command (env -S)");
                            let text = opt(i + 1).to_string();
                            parse_into(&text, depth + 1, p);
                            i += 2;
                        }
                        o if o.starts_with("-S") || o.starts_with("--split-string=") => {
                            p.opaque("it runs text as a command (env -S)");
                            let text = o
                                .strip_prefix("--split-string=")
                                .or_else(|| o.strip_prefix("-S"))
                                .unwrap_or("")
                                .to_string();
                            parse_into(&text, depth + 1, p);
                            i += 1;
                        }
                        o if o.starts_with("--unset=") || o.starts_with("--chdir=") => i += 1,
                        o if o.starts_with('-') && o.len() > 1 => i += 1,
                        _ if w.get(i).is_some_and(is_assignment) => i += 1,
                        _ => break,
                    }
                }
            }
            "nice" => {
                i += 1;
                loop {
                    match opt(i) {
                        "-n" | "--adjustment" => i += 2,
                        "--" => {
                            i += 1;
                            break;
                        }
                        o if o.starts_with("--adjustment=")
                            || (o.starts_with('-') && o.len() > 1) =>
                        {
                            i += 1
                        }
                        _ => break,
                    }
                }
            }
            "timeout" => {
                i += 1;
                loop {
                    match opt(i) {
                        "-s" | "--signal" | "-k" | "--kill-after" => i += 2,
                        "--" => {
                            i += 1;
                            break;
                        }
                        o if o.starts_with('-') && o.len() > 1 => i += 1,
                        _ => break,
                    }
                }
                // The duration.
                i += 1;
            }
            "stdbuf" => {
                i += 1;
                loop {
                    match opt(i) {
                        "-i" | "-o" | "-e" => i += 2,
                        "--" => {
                            i += 1;
                            break;
                        }
                        o if o.starts_with('-') && o.len() > 1 => i += 1,
                        _ => break,
                    }
                }
            }
            "ionice" | "chrt" | "taskset" => {
                i += 1;
                loop {
                    match opt(i) {
                        "-c" | "-n" | "-p" | "-P" | "-u" | "--class" | "--classdata" => i += 2,
                        "--" => {
                            i += 1;
                            break;
                        }
                        o if o.starts_with('-') && o.len() > 1 => i += 1,
                        _ => break,
                    }
                }
                // chrt's priority and taskset's mask come before the
                // command; the tails cover them.
            }
            "sudo" | "doas" => {
                i += 1;
                loop {
                    match opt(i) {
                        "-u" | "-g" | "-C" | "-D" | "-h" | "-p" | "-r" | "-t" | "-T" | "-U"
                        | "--user" | "--group" | "--chdir" | "--host" | "--prompt" | "--role"
                        | "--type" | "--other-user" | "--close-from" => i += 2,
                        "--" => {
                            i += 1;
                            break;
                        }
                        o if o.starts_with('-') && o.len() > 1 => i += 1,
                        _ => break,
                    }
                }
            }
            "xargs" => {
                i += 1;
                loop {
                    match opt(i) {
                        "-a" | "-d" | "-E" | "-I" | "-L" | "-n" | "-P" | "-s" | "--arg-file"
                        | "--delimiter" | "--max-args" | "--max-procs" | "--max-chars"
                        | "--max-lines" | "--replace" | "--eof" | "--process-slot-var" => i += 2,
                        "--" => {
                            i += 1;
                            break;
                        }
                        o if o.starts_with('-') && o.len() > 1 => i += 1,
                        _ => break,
                    }
                }
            }
            "sh" | "bash" | "zsh" | "dash" | "ksh" | "mksh" | "ash" | "fish" | "pwsh"
            | "powershell" => {
                // `-c TEXT` (or `-lc`, `-ec`...): the text is commands.
                let mut k = i + 1;
                let mut text = None;
                while k < w.len() {
                    let o = w[k].text.as_str();
                    if o == "-c"
                        || o == "-Command"
                        || o == "-command"
                        || (o.starts_with('-') && !o.starts_with("--") && o.contains('c'))
                    {
                        text = w.get(k + 1).map(|x| x.text.clone());
                        break;
                    }
                    if !o.starts_with('-') && !o.starts_with('+') {
                        break;
                    }
                    k += 1;
                }
                match text {
                    Some(t) => {
                        p.opaque("it runs a shell on text (sh -c)");
                        parse_into(&t, depth + 1, p);
                    }
                    None => p.opaque("it runs a shell script"),
                }
                wrapped_at.get_or_insert(i);
                break;
            }
            "eval" => {
                p.opaque("it runs text as a command (eval)");
                let text: Vec<String> = w[i + 1..].iter().map(|x| x.text.clone()).collect();
                parse_into(&text.join(" "), depth + 1, p);
                wrapped_at.get_or_insert(i);
                break;
            }
            "source" | "." => {
                p.opaque("it runs a script file (source)");
                break;
            }
            "alias" | "unalias" | "trap" | "enable" => {
                p.opaque("it defines an alias or a trap");
                break;
            }
            // Programs that run the rest in ways not modelled here: every
            // tail is a candidate.
            "watch" | "parallel" | "su" | "script" | "flock" | "chroot" | "unshare" | "nsenter"
            | "firejail" | "systemd-run" | "strace" | "ltrace" | "torsocks" | "proxychains"
            | "proxychains4" | "unbuffer" | "chronic" | "caffeinate" | "busybox" | "run-parts"
            | "entr" | "ssh" => {
                wrapped_at.get_or_insert(i);
                break;
            }
            _ => break,
        }
        if i > start {
            wrapped_at.get_or_insert(start);
            s.wrappers.push(prog);
        }
        // `-- cmd` after a wrapper's options, or nothing more.
        if i >= w.len() {
            break;
        }
    }
    if let Some(at) = wrapped_at {
        s.tails = tails(&w, at + 1);
    }
    let rest: Vec<String> = w[i.min(w.len())..].iter().map(|x| x.text.clone()).collect();
    s.argv = program_args(rest);
    // A git or cargo subcommand from an expansion can't be checked.
    if matches!(
        s.program(),
        Some("git" | "cargo" | "npm" | "gh" | "kubectl" | "docker")
    ) && let Some(k) = w.iter().skip(i + 1).position(|x| !x.text.starts_with('-'))
        && let Some(sub) = w.get(i + 1 + k)
        && (sub.expands || sub.glob || sub.brace)
    {
        p.opaque("its subcommand comes from an expansion");
    }
    // `find ... -exec CMD ... ;`: CMD runs.
    if s.program() == Some("find") {
        let mut k = i + 1;
        while k < w.len() {
            if matches!(w[k].text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                let end = (k + 1..w.len())
                    .find(|&j| matches!(w[j].text.as_str(), ";" | "+"))
                    .unwrap_or(w.len());
                let inner: Vec<Word> = w[k + 1..end].to_vec();
                normalise(
                    inner
                        .iter()
                        .map(|x| x.text.clone())
                        .collect::<Vec<_>>()
                        .join(" "),
                    inner,
                    depth + 1,
                    p,
                );
                k = end;
            }
            k += 1;
        }
    }
    p.commands.push(s);
}

/// Options that make a program run code or write files beyond what a
/// rule for it seems to cover (`find -exec`, `rg --pre`, `sed -i`, `git
/// -c`, `tar --to-command`...): which, if any. An allow rule with a `*`
/// doesn't cover a command that uses one.
pub fn runs_more(argv: &[String]) -> Option<String> {
    let prog = argv.first()?.as_str();
    let args = &argv[1..];
    let any = |pred: &dyn Fn(&str) -> bool| args.iter().find(|a| pred(a)).cloned();
    let flag = |names: &[&str]| {
        any(&|a: &str| {
            names
                .iter()
                .any(|n| a == *n || (n.starts_with("--") && a.starts_with(&format!("{n}="))))
        })
    };
    match prog {
        "find" => flag(&[
            "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf",
            "-fls",
        ]),
        "fd" | "fdfind" => flag(&["-x", "--exec", "-X", "--exec-batch"]),
        "rg" => flag(&["--pre"]),
        "sed" | "gsed" => any(&|a: &str| {
            a == "--in-place"
                || a.starts_with("--in-place=")
                || (a.starts_with('-') && !a.starts_with("--") && a.contains('i'))
        })
        .or_else(|| sed_script_runs(args)),
        "perl" => any(&|a: &str| a.starts_with('-') && !a.starts_with("--") && a.contains('i')),
        "awk" | "gawk" | "mawk" | "nawk" => any(&|a: &str| {
            a.contains("system") || a.contains('|') || a.contains('>') || a.contains("getline")
        }),
        "tar" | "bsdtar" | "gtar" => any(&|a: &str| {
            [
                "--to-command",
                "--use-compress-program",
                "--checkpoint-action",
                "--info-script",
                "--new-volume-script",
                "--rsh-command",
                "--rmt-command",
            ]
            .iter()
            .any(|n| a.starts_with(n))
                || a == "-I"
                || a == "-F"
        }),
        "git" => {
            // Global options first, then the subcommand's.
            let global_end = args
                .iter()
                .position(|a| !a.starts_with('-'))
                .unwrap_or(args.len());
            if let Some(a) = args[..global_end].iter().find(|a| {
                matches!(a.as_str(), "-c" | "--config-env")
                    || a.starts_with("--config-env=")
                    || a.starts_with("--exec-path=")
            }) {
                return Some(a.clone());
            }
            // `git -c`'s value is a word on its own; but the original argv
            // was normalised, so look at every word too.
            let sub = git_subcommand(args);
            let sub_name = sub.first().map(String::as_str).unwrap_or("");
            let opts = &sub[sub.len().min(1)..];
            let has = |names: &[&str]| {
                opts.iter()
                    .find(|a| {
                        names.iter().any(|n| {
                            a.as_str() == *n
                                || (n.starts_with("--") && a.starts_with(&format!("{n}=")))
                        })
                    })
                    .cloned()
            };
            match sub_name {
                "bisect" if opts.first().map(String::as_str) == Some("run") => {
                    Some("bisect run".into())
                }
                "submodule" if opts.iter().any(|a| a == "foreach") => Some("foreach".into()),
                "filter-branch" => Some("filter-branch".into()),
                "rebase" => has(&["-x", "--exec"]),
                "difftool" | "mergetool" => has(&["-x", "--extcmd", "-t", "--tool"]),
                "clone" | "fetch" | "pull" | "ls-remote" | "push" | "archive" | "remote" => has(&[
                    "-u",
                    "--upload-pack",
                    "--receive-pack",
                    "--exec",
                    "-c",
                    "--config",
                ]),
                _ => has(&[
                    "--output",
                    "--ext-diff",
                    "--textconv",
                    "--upload-pack",
                    "--receive-pack",
                ]),
            }
        }
        "cargo" => flag(&["--config", "-Z"]),
        "rsync" => flag(&["-e", "--rsh", "--rsync-path"]),
        "ssh" | "scp" | "sftp" => any(&|a: &str| {
            let l = a.to_ascii_lowercase();
            l.contains("proxycommand")
                || l.contains("localcommand")
                || l.contains("permitlocalcommand")
        }),
        "zip" => flag(&["-T", "-TT", "--unzip-command"]),
        "sort" => flag(&["--compress-program"]),
        "less" | "more" | "man" => flag(&["-P", "--pager"]),
        "xargs" | "env" | "nice" | "nohup" | "timeout" | "stdbuf" | "command" | "exec" => {
            Some(prog.to_string())
        }
        _ => None,
    }
}

/// Whether a sed script among `args` runs a command (`e`, the `e` flag of
/// `s`) or writes a file (`w`, `W`, the `w` flag).
fn sed_script_runs(args: &[String]) -> Option<String> {
    let mut scripts: Vec<&str> = Vec::new();
    let mut k = 0;
    let mut had_e = false;
    while k < args.len() {
        let a = args[k].as_str();
        if a == "-e" || a == "--expression" {
            if let Some(s) = args.get(k + 1) {
                scripts.push(s);
            }
            had_e = true;
            k += 2;
            continue;
        }
        if let Some(s) = a.strip_prefix("--expression=") {
            scripts.push(s);
            had_e = true;
        } else if a == "-f" || a == "--file" {
            // A script from a file: can't be read here.
            return Some(a.to_string());
        } else if !a.starts_with('-') && !had_e && scripts.is_empty() {
            scripts.push(a);
        }
        k += 1;
    }
    for script in scripts {
        for cmd in script.split([';', '\n']) {
            let c = cmd.trim_start();
            // Skip an address: numbers, `$`, `,`, `/re/`, `!`.
            let mut chars = c.chars().peekable();
            let mut rest = String::new();
            let mut in_re = false;
            for ch in chars.by_ref() {
                if in_re {
                    if ch == '/' {
                        in_re = false;
                    }
                    continue;
                }
                match ch {
                    '0'..='9' | '$' | ',' | '!' | ' ' | '~' | '+' => {}
                    '/' => in_re = true,
                    other => {
                        rest.push(other);
                        break;
                    }
                }
            }
            rest.extend(chars);
            let mut it = rest.chars();
            match it.next() {
                Some('e' | 'w' | 'W') => return Some(format!("sed {}", rest.trim())),
                Some('s') => {
                    let Some(d) = it.next() else { continue };
                    let body: String = it.collect();
                    // Past the pattern and the replacement: the flags.
                    let mut seen = 0;
                    let mut flags = String::new();
                    let mut esc = false;
                    for ch in body.chars() {
                        if seen == 2 {
                            flags.push(ch);
                            continue;
                        }
                        if esc {
                            esc = false;
                        } else if ch == '\\' {
                            esc = true;
                        } else if ch == d {
                            seen += 1;
                        }
                    }
                    if flags.contains('e') || flags.contains('w') {
                        return Some(format!("sed s///{flags}"));
                    }
                }
                _ => {}
            }
        }
    }
    None
}
