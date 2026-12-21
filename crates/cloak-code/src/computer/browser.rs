//! The browser-only sandbox: the session's private headless browser
//! ([`crate::browser`]) as a screen. Pictures come from
//! `Page.captureScreenshot`, input goes as DevTools `Input.*` events, and
//! the screen as text is the page's text and elements. Everything else
//! holds as for the browser tools: a throwaway profile, each site in a
//! context of its own, every connection through cloak's proxy, a link to
//! another site stopped (the model opens it with `browser_navigate`).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cloak_computer::keys::Key;
use cloak_computer::{Button, Frame, Input, Kind, Point, Screen};
use serde_json::{Value, json};

use crate::browser::Browser;
use crate::tools::Context;

#[derive(Default)]
struct State {
    pointer: (i32, i32),
    /// Buttons held (DevTools' bits).
    buttons: u32,
    /// Modifiers held (DevTools' bits).
    modifiers: u32,
    /// The last press: when, where, which, how many in a row.
    last: Option<(Instant, (i32, i32), Button, u32)>,
}

/// The private browser, as a screen.
pub struct BrowserScreen {
    browser: Arc<Browser>,
    size: (u32, u32),
    ctx: Mutex<Option<Context>>,
    state: Mutex<State>,
    notes: Mutex<Vec<String>>,
}

fn bit(b: Button) -> u32 {
    match b {
        Button::Left => 1,
        Button::Right => 2,
        Button::Middle => 4,
        Button::Back => 8,
        Button::Forward => 16,
    }
}

/// The DevTools key event for a key.
pub fn key_event(k: &Key, down: bool, modifiers: u32) -> Value {
    // Text only without ctrl, alt or meta (with them it's a shortcut).
    let text = if down && modifiers & 7 == 0 {
        k.text()
    } else {
        None
    };
    let kind = match (down, &text) {
        (false, _) => "keyUp",
        (true, Some(_)) => "keyDown",
        (true, None) => "rawKeyDown",
    };
    let mut e = json!({
        "type": kind,
        "key": k.key,
        "code": k.code,
        "windowsVirtualKeyCode": k.vk,
        "nativeVirtualKeyCode": k.vk,
        "modifiers": modifiers,
    });
    if let Some(t) = text {
        e["text"] = t.clone().into();
        e["unmodifiedText"] = t.into();
    }
    e
}

impl BrowserScreen {
    /// The session's browser, its pages `size` pixels.
    pub fn new(browser: Arc<Browser>, size: (u32, u32)) -> BrowserScreen {
        BrowserScreen {
            browser,
            size,
            ctx: Mutex::default(),
            state: Mutex::default(),
            notes: Mutex::default(),
        }
    }

    /// The tool call's context (how the browser asks the user, the
    /// session's sandbox): set before each call.
    pub fn set_context(&self, ctx: Context) {
        *self.ctx.lock().unwrap() = Some(ctx);
    }

    fn ctx(&self) -> Result<Context, String> {
        self.ctx
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| "the browser isn't ready".to_string())
    }

    /// The DevTools commands for some input; and whether to wait for
    /// what they start (a navigation).
    fn calls(&self, inputs: &[Input]) -> (Vec<(&'static str, Value)>, bool) {
        let mut st = self.state.lock().unwrap();
        let mut calls = Vec::new();
        let mut wait = false;
        for i in inputs {
            match i {
                Input::Move(p) => {
                    st.pointer = (p.x, p.y);
                    calls.push((
                        "Input.dispatchMouseEvent",
                        json!({"type": "mouseMoved", "x": p.x, "y": p.y, "buttons": st.buttons,
                               "modifiers": st.modifiers}),
                    ));
                }
                Input::Press(b) => {
                    let now = Instant::now();
                    let count = match st.last {
                        Some((t, at, lb, n))
                            if lb == *b
                                && at == st.pointer
                                && now.duration_since(t) < Duration::from_millis(500) =>
                        {
                            n + 1
                        }
                        _ => 1,
                    };
                    st.last = Some((now, st.pointer, *b, count));
                    st.buttons |= bit(*b);
                    calls.push((
                        "Input.dispatchMouseEvent",
                        json!({"type": "mousePressed", "x": st.pointer.0, "y": st.pointer.1,
                               "button": b.name(), "buttons": st.buttons, "clickCount": count,
                               "modifiers": st.modifiers}),
                    ));
                }
                Input::Release(b) => {
                    st.buttons &= !bit(*b);
                    let count = st.last.map(|l| l.3).unwrap_or(1);
                    calls.push((
                        "Input.dispatchMouseEvent",
                        json!({"type": "mouseReleased", "x": st.pointer.0, "y": st.pointer.1,
                               "button": b.name(), "buttons": st.buttons, "clickCount": count,
                               "modifiers": st.modifiers}),
                    ));
                    wait = true;
                }
                Input::KeyDown(k) => {
                    if let Some(m) = k.modifier {
                        st.modifiers |= m.cdp_bit();
                    }
                    calls.push(("Input.dispatchKeyEvent", key_event(k, true, st.modifiers)));
                }
                Input::KeyUp(k) => {
                    if let Some(m) = k.modifier {
                        st.modifiers &= !m.cdp_bit();
                    } else {
                        wait = true;
                    }
                    calls.push(("Input.dispatchKeyEvent", key_event(k, false, st.modifiers)));
                }
                Input::Text(t) => {
                    calls.push(("Input.insertText", json!({"text": t})));
                    wait = true;
                }
                Input::Wheel { dx, dy } => {
                    calls.push((
                        "Input.dispatchMouseEvent",
                        json!({"type": "mouseWheel", "x": st.pointer.0, "y": st.pointer.1,
                               "deltaX": dx * 100, "deltaY": dy * 100,
                               "modifiers": st.modifiers}),
                    ));
                    wait = true;
                }
            }
        }
        (calls, wait)
    }
}

#[async_trait::async_trait]
impl Screen for BrowserScreen {
    fn label(&self) -> String {
        match self.browser.current_site() {
            Some(site) => format!("the private browser ({site})"),
            None => "the private browser".into(),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Sandbox
    }

    async fn size(&self) -> Result<(u32, u32), String> {
        Ok(self.size)
    }

    async fn capture(&self) -> Result<Frame, String> {
        if !self.browser.has_page().await {
            self.notes
                .lock()
                .unwrap()
                .push("no page is open: open one with browser_navigate".into());
            return Ok(Frame::solid(self.size.0, self.size.1, [255, 255, 255]));
        }
        let ctx = self.ctx()?;
        let (png, _url) = self.browser.screenshot(false, &ctx).await?;
        Frame::decode(&png)
    }

    async fn send(&self, inputs: &[Input]) -> Result<(), String> {
        let (calls, wait) = self.calls(inputs);
        if calls.is_empty() {
            return Ok(());
        }
        let ctx = self.ctx()?;
        let notes = self.browser.input(calls, wait, &ctx).await?;
        self.notes.lock().unwrap().extend(notes);
        Ok(())
    }

    async fn pointer(&self) -> Result<Point, String> {
        let (x, y) = self.state.lock().unwrap().pointer;
        Ok(Point::new(x, y))
    }

    async fn text(&self) -> Result<Option<String>, String> {
        if !self.browser.has_page().await {
            return Ok(Some(
                "(no page is open: open one with browser_navigate)".into(),
            ));
        }
        let ctx = self.ctx()?;
        let (page, notes) = self.browser.read(&ctx).await?;
        self.notes.lock().unwrap().extend(notes);
        let mut s = format!(
            "Title: {}\nURL: {}\n\nText:\n{}\n\nElements:\n{}",
            cloak_reqwest::safe::line(&page.title),
            cloak_reqwest::safe::line(&page.url),
            page.text.trim(),
            page.snapshot
        );
        s = cloak_reqwest::safe::text(&s).into_owned();
        Ok(Some(s))
    }

    fn take_notes(&self) -> Vec<String> {
        std::mem::take(&mut *self.notes.lock().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_computer::keys;

    #[test]
    fn key_events() {
        let a = keys::key("a").unwrap();
        let e = key_event(&a, true, 0);
        assert_eq!(e["type"], "keyDown");
        assert_eq!(e["text"], "a");
        // With ctrl: a shortcut, no text.
        let e = key_event(&a, true, 2);
        assert_eq!(e["type"], "rawKeyDown");
        assert!(e.get("text").is_none());
        let enter = keys::key("Return").unwrap();
        assert_eq!(key_event(&enter, true, 0)["text"], "\r");
        assert_eq!(key_event(&enter, false, 0)["type"], "keyUp");
    }
}
