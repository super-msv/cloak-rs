//! The driver: a model's [`Action`] in, low-level input to a [`Screen`]
//! out, and what the model should see after (a screenshot scaled to its
//! display, or text).
//!
//! It also holds the [`Control`] a person watching uses: pause the agent
//! (its next action waits), take over (pause, and drive the screen
//! yourself), and the latest picture for a live view.
//!
//! ```
//! # #[tokio::main(flavor = "current_thread")] async fn main() {
//! use std::sync::Arc;
//! use cloak_computer::{Action, Computer, FakeScreen, Input, Options, Point};
//!
//! let screen = Arc::new(FakeScreen::new(2560, 1600));
//! let computer = Computer::new(screen.clone(), Options::default());
//! let out = computer
//!     .run(&Action::parse(&serde_json::json!({"action": "left_click", "coordinate": [100, 50]})).unwrap())
//!     .await
//!     .unwrap();
//! // The model's (100, 50) is the screen's (200, 100).
//! assert_eq!(screen.inputs()[0], Input::Move(Point::new(200, 100)));
//! let shot = out.shot.unwrap();
//! assert_eq!((shot.width, shot.height), (1280, 800));
//! # }
//! ```

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use crate::action::{Action, Button, Direction, Point};
use crate::frame::{DEFAULT_SIZE, Format, MAX_SIZE, Scale, Shot};
use crate::keys;
use crate::screen::{Input, Kind, Screen};

/// How the driver works.
#[derive(Clone, Debug)]
pub struct Options {
    /// The display size the model is shown (and its coordinates are in).
    pub size: (u32, u32),
    /// How screenshots are encoded.
    pub format: Format,
    /// How long to let the screen settle after an action before looking.
    pub settle: Duration,
    /// Look after every action (the model sees what it did).
    pub screenshot_after: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            size: DEFAULT_SIZE,
            format: Format::Png,
            settle: Duration::from_millis(400),
            screenshot_after: true,
        }
    }
}

impl Options {
    /// The size, checked: 200×200 at least, [`MAX_SIZE`] at most.
    pub fn checked_size(w: u32, h: u32) -> Result<(u32, u32), String> {
        if w < 200 || h < 200 || w > MAX_SIZE.0 || h > MAX_SIZE.1 {
            return Err(format!(
                "the display size {w}×{h} is out of range: between 200×200 and {}×{}",
                MAX_SIZE.0, MAX_SIZE.1
            ));
        }
        Ok((w, h))
    }
}

/// What an action gave the model.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// What happened, for the model.
    pub text: String,
    /// What the screen looks like now (or the zoomed region).
    pub shot: Option<Shot>,
}

/// What a person watching can do: pause, take over, see.
pub struct Control {
    paused: watch::Sender<bool>,
    /// Who paused it (`you`, `the desktop app`), for the model's note.
    by: Mutex<String>,
    latest: watch::Sender<Option<Arc<Shot>>>,
    last: Mutex<String>,
}

impl Default for Control {
    fn default() -> Self {
        Control {
            paused: watch::Sender::new(false),
            by: Mutex::default(),
            latest: watch::Sender::new(None),
            last: Mutex::default(),
        }
    }
}

impl Control {
    /// Pauses the agent: its next action waits until [`Control::resume`].
    pub fn pause(&self, by: &str) {
        *self.by.lock().unwrap() = by.to_string();
        self.paused.send_replace(true);
    }

    /// Lets it go on.
    pub fn resume(&self) {
        self.paused.send_replace(false);
    }

    /// Whether it's paused.
    pub fn is_paused(&self) -> bool {
        *self.paused.borrow()
    }

    /// Waits while paused; returns how long it waited (zero if it
    /// wasn't).
    pub async fn wait_while_paused(&self) -> Duration {
        let start = std::time::Instant::now();
        let mut rx = self.paused.subscribe();
        let _ = rx.wait_for(|p| !*p).await;
        start.elapsed()
    }

    /// The latest screenshot the model was shown, as it changes.
    pub fn frames(&self) -> watch::Receiver<Option<Arc<Shot>>> {
        self.latest.subscribe()
    }

    /// The pause state, as it changes.
    pub fn pauses(&self) -> watch::Receiver<bool> {
        self.paused.subscribe()
    }

    /// The agent's last action, for people.
    pub fn last_action(&self) -> String {
        self.last.lock().unwrap().clone()
    }

    fn publish(&self, shot: &Shot) {
        self.latest.send_replace(Some(Arc::new(shot.clone())));
    }
}

/// A screen, driven for a model.
pub struct Computer {
    screen: Arc<dyn Screen>,
    options: Options,
    scale: Mutex<Option<Scale>>,
    control: Arc<Control>,
}

impl Computer {
    /// Drives `screen`.
    pub fn new(screen: Arc<dyn Screen>, options: Options) -> Computer {
        Computer {
            screen,
            options,
            scale: Mutex::default(),
            control: Arc::default(),
        }
    }

    /// The screen.
    pub fn screen(&self) -> &Arc<dyn Screen> {
        &self.screen
    }

    /// The options.
    pub fn options(&self) -> &Options {
        &self.options
    }

    /// What a person watching can do.
    pub fn control(&self) -> &Arc<Control> {
        &self.control
    }

    /// The model's display size.
    pub fn display(&self) -> (u32, u32) {
        self.options.size
    }

    /// The mapping between the model's pixels and the screen's, for the
    /// screen's size now.
    pub async fn scale(&self) -> Result<Scale, String> {
        let size = self.screen.size().await?;
        let mut s = self.scale.lock().unwrap();
        match *s {
            Some(sc) if sc.screen == size => Ok(sc),
            _ => {
                let sc = Scale::fit(size, self.options.size);
                *s = Some(sc);
                Ok(sc)
            }
        }
    }

    /// What the model sees now.
    pub async fn screenshot(&self) -> Result<Shot, String> {
        let scale = self.scale().await?;
        let frame = self.screen.capture().await?;
        let shot = scale.render(&frame, self.options.format)?;
        self.control.publish(&shot);
        Ok(shot)
    }

    /// Input from the person watching (taking over), in the model's
    /// pixels (the live view shows the model's picture): runs even while
    /// the agent is paused.
    pub async fn user_input(&self, inputs: &[Input]) -> Result<(), String> {
        let scale = self.scale().await?;
        let mapped: Vec<Input> = inputs
            .iter()
            .map(|i| match i {
                Input::Move(p) => Input::Move(scale.to_screen(*p)),
                other => other.clone(),
            })
            .collect();
        self.screen.send(&mapped).await
    }

    /// Does what the model asked, and says what came of it. Waits first
    /// while a person has it paused.
    pub async fn run(&self, action: &Action) -> Result<Outcome, String> {
        let waited = self.control.wait_while_paused().await;
        *self.control.last.lock().unwrap() = action.summary();
        let mut out = self.act(action).await?;
        if waited > Duration::from_millis(500) {
            let by = self.control.by.lock().unwrap().clone();
            out.text = format!(
                "(The user paused you{} for {}s and may have changed the screen: look before \
                 relying on what you saw.) {}",
                if by.is_empty() {
                    String::new()
                } else {
                    format!(" from {by}")
                },
                waited.as_secs(),
                out.text
            );
        }
        Ok(out)
    }

    async fn act(&self, action: &Action) -> Result<Outcome, String> {
        let scale = self.scale().await?;
        let (mw, mh) = scale.model;
        let at = |p: Point| -> Result<Point, String> {
            if scale.outside(p) {
                return Err(format!(
                    "({}, {}) is outside the screen, which is {mw}×{mh} pixels",
                    p.x, p.y
                ));
            }
            Ok(scale.to_screen(p))
        };
        let mut inputs = Vec::new();
        let mut text = format!("{}: done.", action.summary());
        match action {
            Action::Screenshot => {
                return Ok(Outcome {
                    text: format!("The screen ({mw}×{mh})."),
                    shot: Some(self.screenshot().await?),
                });
            }
            Action::Click {
                at: p,
                button,
                count,
                hold,
            } => {
                let held = match hold {
                    Some(h) => keys::modifiers(h)?,
                    None => Vec::new(),
                };
                if let Some(p) = p {
                    inputs.push(Input::Move(at(*p)?));
                }
                inputs.extend(held.iter().cloned().map(Input::KeyDown));
                self.screen.send(&inputs).await?;
                for i in 0..(*count).clamp(1, 3) {
                    if i > 0 {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    }
                    self.screen
                        .send(&[Input::Press(*button), Input::Release(*button)])
                        .await?;
                }
                let up: Vec<Input> = held.into_iter().rev().map(Input::KeyUp).collect();
                self.screen.send(&up).await?;
                inputs.clear();
            }
            Action::MouseMove { to } => inputs.push(Input::Move(at(*to)?)),
            Action::Drag { path } => {
                let pts: Vec<Point> = path.iter().map(|p| at(*p)).collect::<Result<_, _>>()?;
                self.screen
                    .send(&[Input::Move(pts[0]), Input::Press(Button::Left)])
                    .await?;
                // Through the path in small steps, so apps see a drag.
                for w in pts.windows(2) {
                    for step in 1..=8 {
                        let f = step as f64 / 8.0;
                        let p = Point::new(
                            w[0].x + ((w[1].x - w[0].x) as f64 * f).round() as i32,
                            w[0].y + ((w[1].y - w[0].y) as f64 * f).round() as i32,
                        );
                        tokio::time::sleep(Duration::from_millis(12)).await;
                        self.screen.send(&[Input::Move(p)]).await?;
                    }
                }
                inputs.push(Input::Release(Button::Left));
            }
            Action::MouseDown { at: p } | Action::MouseUp { at: p } => {
                if let Some(p) = p {
                    inputs.push(Input::Move(at(*p)?));
                }
                inputs.push(if matches!(action, Action::MouseDown { .. }) {
                    Input::Press(Button::Left)
                } else {
                    Input::Release(Button::Left)
                });
            }
            Action::Scroll {
                at: p,
                direction,
                amount,
                hold,
            } => {
                let held = match hold {
                    Some(h) => keys::modifiers(h)?,
                    None => Vec::new(),
                };
                if let Some(p) = p {
                    inputs.push(Input::Move(at(*p)?));
                }
                inputs.extend(held.iter().cloned().map(Input::KeyDown));
                let n = *amount as i32;
                inputs.push(match direction {
                    Direction::Up => Input::Wheel { dx: 0, dy: -n },
                    Direction::Down => Input::Wheel { dx: 0, dy: n },
                    Direction::Left => Input::Wheel { dx: -n, dy: 0 },
                    Direction::Right => Input::Wheel { dx: n, dy: 0 },
                });
                inputs.extend(held.into_iter().rev().map(Input::KeyUp));
            }
            Action::Type { text: t } => inputs.push(Input::Text(t.clone())),
            Action::Key { keys: k } => {
                for combo in keys::parse(k)? {
                    inputs.extend(combo.keys.iter().cloned().map(Input::KeyDown));
                    inputs.extend(combo.keys.into_iter().rev().map(Input::KeyUp));
                }
            }
            Action::HoldKey { keys: k, seconds } => {
                let held: Vec<keys::Key> = keys::parse(&k.replace(' ', "+"))?
                    .into_iter()
                    .flat_map(|c| c.keys)
                    .collect();
                let down: Vec<Input> = held.iter().cloned().map(Input::KeyDown).collect();
                self.screen.send(&down).await?;
                tokio::time::sleep(Duration::from_secs_f64(*seconds)).await;
                inputs.extend(held.into_iter().rev().map(Input::KeyUp));
            }
            Action::Wait { seconds } => {
                tokio::time::sleep(Duration::from_secs_f64(*seconds)).await;
                text = format!("Waited {seconds}s.");
            }
            Action::CursorPosition => {
                let p = scale.to_model(self.screen.pointer().await?);
                return Ok(Outcome {
                    text: format!("The pointer is at ({}, {}).", p.x, p.y),
                    shot: None,
                });
            }
            Action::Zoom { from, to } => {
                at(*from)?;
                at(*to)?;
                let frame = self.screen.capture().await?;
                let shot = scale.zoom(&frame, *from, *to, self.options.format)?;
                return Ok(Outcome {
                    text: format!(
                        "The region ({}, {})-({}, {}), closer ({}×{}). Its pixels aren't the \
                         screen's: keep using the screen's coordinates.",
                        from.x, from.y, to.x, to.y, shot.width, shot.height
                    ),
                    shot: Some(shot),
                });
            }
            Action::Describe => {
                let t = self.screen.text().await?;
                return Ok(Outcome {
                    text: match t {
                        Some(t) => format!("The screen, as text:\n{t}"),
                        None => "This screen has no text description (no accessibility tree \
                                 here): take a screenshot instead."
                            .into(),
                    },
                    shot: None,
                });
            }
        }
        if !inputs.is_empty() {
            self.screen.send(&inputs).await?;
        }
        let shot = if self.options.screenshot_after || matches!(action, Action::Wait { .. }) {
            tokio::time::sleep(self.options.settle).await;
            Some(self.screenshot().await?)
        } else {
            None
        };
        Ok(Outcome { text, shot })
    }

    /// Whose screen it is.
    pub fn kind(&self) -> Kind {
        self.screen.kind()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::FakeScreen;
    use serde_json::json;

    fn act(v: serde_json::Value) -> Action {
        Action::parse(&v).unwrap()
    }

    fn quick() -> Options {
        Options {
            settle: Duration::ZERO,
            ..Options::default()
        }
    }

    #[tokio::test]
    async fn clicks_map_to_the_screen() {
        let s = Arc::new(FakeScreen::new(1920, 1080));
        let c = Computer::new(s.clone(), quick());
        // 1920×1080 in 1280×800: 1280×720, bars of 40 above and below.
        c.run(&act(
            json!({"action": "double_click", "coordinate": [640, 400], "text": "shift"}),
        ))
        .await
        .unwrap();
        let i = s.inputs();
        assert_eq!(i[0], Input::Move(Point::new(960, 540)));
        assert!(matches!(&i[1], Input::KeyDown(k) if k.key == "Shift"));
        assert_eq!(
            i.iter()
                .filter(|x| **x == Input::Press(Button::Left))
                .count(),
            2
        );
        assert!(matches!(i.last(), Some(Input::KeyUp(k)) if k.key == "Shift"));
    }

    #[tokio::test]
    async fn outside_the_screen_is_refused() {
        let s = Arc::new(FakeScreen::new(1280, 800));
        let c = Computer::new(s.clone(), quick());
        let e = c
            .run(&act(
                json!({"action": "left_click", "coordinate": [1300, 10]}),
            ))
            .await
            .unwrap_err();
        assert!(e.contains("outside the screen"), "{e}");
        assert!(s.inputs().is_empty());
    }

    #[tokio::test]
    async fn keys_typing_scrolling_and_drags() {
        let s = Arc::new(FakeScreen::new(1280, 800));
        let c = Computer::new(s.clone(), quick());
        c.run(&act(json!({"action": "key", "text": "ctrl+l"})))
            .await
            .unwrap();
        let i = s.inputs();
        assert_eq!(i.len(), 4);
        assert!(matches!(&i[0], Input::KeyDown(k) if k.key == "Control"));
        assert!(matches!(&i[3], Input::KeyUp(k) if k.key == "Control"));
        s.clear();
        c.run(&act(json!({"action": "type", "text": "héllo"})))
            .await
            .unwrap();
        assert_eq!(s.inputs(), vec![Input::Text("héllo".into())]);
        s.clear();
        c.run(&act(
            json!({"action": "scroll", "scroll_direction": "up", "scroll_amount": 5}),
        ))
        .await
        .unwrap();
        assert_eq!(s.inputs(), vec![Input::Wheel { dx: 0, dy: -5 }]);
        s.clear();
        c.run(&act(json!({"action": "left_click_drag", "start_coordinate": [0, 0], "coordinate": [80, 80]})))
            .await
            .unwrap();
        let i = s.inputs();
        assert_eq!(i[0], Input::Move(Point::new(0, 0)));
        assert_eq!(i[1], Input::Press(Button::Left));
        assert_eq!(i[i.len() - 2], Input::Move(Point::new(80, 80)));
        assert_eq!(i[i.len() - 1], Input::Release(Button::Left));
        assert!(i.len() > 6, "moves through the path");
    }

    #[tokio::test]
    async fn looking_and_the_pointer() {
        let s = Arc::new(FakeScreen::new(2560, 1600).with_text("[button] OK"));
        let c = Computer::new(s.clone(), quick());
        s.send(&[Input::Move(Point::new(1000, 400))]).await.unwrap();
        let o = c
            .run(&act(json!({"action": "cursor_position"})))
            .await
            .unwrap();
        assert_eq!(o.text, "The pointer is at (500, 200).");
        assert!(o.shot.is_none());
        let o = c.run(&act(json!({"action": "describe"}))).await.unwrap();
        assert!(o.text.contains("[button] OK"));
        let o = c.run(&act(json!({"action": "screenshot"}))).await.unwrap();
        assert_eq!(o.shot.unwrap().width, 1280);
        let o = c
            .run(&act(json!({"action": "zoom", "region": [0, 0, 100, 100]})))
            .await
            .unwrap();
        assert_eq!(o.shot.unwrap().width, 201);
    }

    #[tokio::test]
    async fn pause_waits_and_says_so() {
        let s = Arc::new(FakeScreen::new(1280, 800));
        let c = Arc::new(Computer::new(s.clone(), quick()));
        c.control().pause("the desktop app");
        assert!(c.control().is_paused());
        let c2 = c.clone();
        let run = tokio::spawn(async move {
            c2.run(&Action::Key {
                keys: "Return".into(),
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(s.inputs().is_empty(), "nothing while paused");
        // The person takes over meanwhile: their input goes through.
        c.user_input(&[Input::Move(Point::new(10, 10))])
            .await
            .unwrap();
        assert_eq!(s.inputs().len(), 1);
        c.control().resume();
        let out = run.await.unwrap().unwrap();
        assert!(
            out.text.contains("paused you from the desktop app"),
            "{}",
            out.text
        );
        assert_eq!(s.inputs().len(), 3);
        // The live view saw the screenshot.
        assert!(c.control().frames().borrow().is_some());
        assert_eq!(c.control().last_action(), "key Return");
    }
}
