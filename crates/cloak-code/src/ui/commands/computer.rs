//! `/computer`: computer use in this session. Bare: where it is and
//! whether it runs. `sandbox`, `browser`, `desktop`: switch (what ran
//! stops; your own desktop asks again before its first use). `pause`,
//! `resume`: hold the model's actions while you do something yourself.
//! `stop`: stop the desktop (it starts again when next used). `off`,
//! `on`: take the tool from the model for the session, or give it back.

use super::{Command, Cx, Flow};
use crate::computer::Mode;
use crate::setup::App;

/// `/computer`.
pub const COMPUTER: Command = Command {
    name: "computer",
    aliases: &[],
    help: "computer use: where it is, switch, pause, resume, stop, off",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn args(_: &App) -> Vec<(String, String)> {
    [
        ("sandbox", "a virtual desktop of its own, sandboxed"),
        ("browser", "the private headless browser only"),
        (
            "desktop",
            "your own screen (asks first: screenshots go to the provider)",
        ),
        ("pause", "hold the model's actions"),
        ("resume", "let it carry on"),
        ("stop", "stop the desktop and its apps"),
        ("off", "take the computer tool away for this session"),
        ("on", "give it back"),
    ]
    .into_iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

/// What `/computer WORDS` does, as the lines to show (or an error).
pub async fn act(app: &App, args: &[String]) -> Result<String, String> {
    let Some(c) = &app.computer else {
        return Err(
            "computer use is off: start with --computer (sandbox, browser or desktop), or set \
             [computer] mode in your code.toml"
                .into(),
        );
    };
    match args.first().map(String::as_str) {
        None | Some("status") => Ok(c.status().await),
        Some("pause") => match c.control() {
            Some(ctl) => {
                ctl.pause("you");
                Ok("Paused: the model's next action waits until /computer resume.".into())
            }
            None => Err("the computer isn't running yet".into()),
        },
        Some("resume") => match c.control() {
            Some(ctl) => {
                ctl.resume();
                Ok("Resumed.".into())
            }
            None => Err("the computer isn't running yet".into()),
        },
        Some("stop") => Ok(if c.stop().await {
            "Stopped (it starts again when the model next uses it).".into()
        } else {
            "It wasn't running.".into()
        }),
        Some("off") => {
            c.set_off(true).await;
            Ok("The computer is off for this session: /computer on gives it back.".into())
        }
        Some("on") => {
            c.set_off(false).await;
            Ok(c.status().await)
        }
        Some(other) => {
            let mode = Mode::parse(other).ok_or_else(|| {
                format!(
                    "/computer {other}: use sandbox, browser, desktop, pause, resume, stop, off \
                     or on"
                )
            })?;
            c.can_switch(mode)?;
            c.switch(mode).await;
            c.set_off(false).await;
            let mut line = c.status().await;
            if mode == Mode::Desktop {
                line.push_str(
                    "\nEvery screenshot of your screen goes to the model's provider, whatever \
                     it shows.",
                );
            }
            Ok(line)
        }
    }
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    match act(app, &args).await {
        Ok(text) => ui.notice(&text),
        Err(e) => ui.error(&e),
    }
    Flow::Continue
}
