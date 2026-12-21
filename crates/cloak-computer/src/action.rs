//! The actions a model can take: one vocabulary, read from the shapes the
//! APIs use.
//!
//! The names are the common computer-use set (Anthropic's computer tool
//! uses the same): `screenshot`, `left_click`, `right_click`,
//! `middle_click`, `double_click`, `triple_click`, `mouse_move`,
//! `left_click_drag`, `left_mouse_down`, `left_mouse_up`, `scroll`,
//! `type`, `key`, `hold_key`, `wait`, `cursor_position` and `zoom`, plus
//! `describe` (the screen as text, for models that can't see images).
//! [`Action::parse`] reads them (the `computer` function tool's input, or
//! Anthropic's); [`Action::from_openai`] reads OpenAI's computer-use
//! actions and [`Action::to_openai`] writes them back.
//!
//! Coordinates are in the model's space (the screenshot it was shown):
//! [`crate::Scale`] maps them to the screen.
//!
//! ```
//! use cloak_computer::{Action, Button, Point};
//! use serde_json::json;
//!
//! let a = Action::parse(&json!({"action": "double_click", "coordinate": [10, 20]})).unwrap();
//! assert_eq!(a, Action::Click { at: Some(Point::new(10, 20)), button: Button::Left, count: 2, hold: None });
//!
//! let o = Action::from_openai(&json!({"type": "keypress", "keys": ["CTRL", "L"]})).unwrap();
//! assert_eq!(o, Action::Key { keys: "ctrl+l".into() });
//! ```

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// A point, in pixels from the top left.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    /// Across.
    pub x: i32,
    /// Down.
    pub y: i32,
}

impl Point {
    /// `(x, y)`.
    pub const fn new(x: i32, y: i32) -> Point {
        Point { x, y }
    }
}

/// A mouse button.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Button {
    /// The main one.
    Left,
    /// The context menu's.
    Right,
    /// The wheel.
    Middle,
    /// Back (browsers).
    Back,
    /// Forward.
    Forward,
}

impl Button {
    /// Its name.
    pub fn name(self) -> &'static str {
        match self {
            Button::Left => "left",
            Button::Right => "right",
            Button::Middle => "middle",
            Button::Back => "back",
            Button::Forward => "forward",
        }
    }
}

/// Which way to scroll.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Toward the top.
    Up,
    /// Toward the bottom.
    Down,
    /// Toward the start of a line.
    Left,
    /// Toward its end.
    Right,
}

impl Direction {
    fn parse(s: &str) -> Option<Direction> {
        Some(match s.to_ascii_lowercase().as_str() {
            "up" => Direction::Up,
            "down" => Direction::Down,
            "left" => Direction::Left,
            "right" => Direction::Right,
            _ => return None,
        })
    }

    /// Its name.
    pub fn name(self) -> &'static str {
        match self {
            Direction::Up => "up",
            Direction::Down => "down",
            Direction::Left => "left",
            Direction::Right => "right",
        }
    }
}

/// The longest wait one action may ask for, in seconds.
pub const MAX_WAIT: f64 = 30.0;
/// The most characters one `type` action may type.
pub const MAX_TYPE: usize = 10_000;
/// The most scroll steps one action may take.
pub const MAX_SCROLL: u32 = 50;

/// One thing to do on the screen.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// Look.
    Screenshot,
    /// Click `count` times (1 to 3) at a point (or where the pointer is),
    /// holding `hold`'s keys (`shift`, `ctrl+alt`) if any.
    Click {
        /// Where (none: where the pointer is).
        at: Option<Point>,
        /// Which button.
        button: Button,
        /// 1, 2 or 3.
        count: u8,
        /// Keys held down meanwhile.
        hold: Option<String>,
    },
    /// Move the pointer.
    MouseMove {
        /// Where to.
        to: Point,
    },
    /// Press the left button at the first point, move through the rest,
    /// let go at the last.
    Drag {
        /// Two points or more.
        path: Vec<Point>,
    },
    /// Press the left button (and keep it down).
    MouseDown {
        /// Where (none: where the pointer is).
        at: Option<Point>,
    },
    /// Let the left button go.
    MouseUp {
        /// Where (none: where the pointer is).
        at: Option<Point>,
    },
    /// Scroll `amount` steps at a point (or where the pointer is).
    Scroll {
        /// Where.
        at: Option<Point>,
        /// Which way.
        direction: Direction,
        /// How many steps (a wheel's clicks).
        amount: u32,
        /// Keys held down meanwhile.
        hold: Option<String>,
    },
    /// Type text.
    Type {
        /// What.
        text: String,
    },
    /// Press a key or a combination (`Return`, `ctrl+s`); several,
    /// separated by spaces, one after the other.
    Key {
        /// xdotool-style names.
        keys: String,
    },
    /// Hold keys down for a while.
    HoldKey {
        /// The keys (`shift`).
        keys: String,
        /// For how long, in seconds.
        seconds: f64,
    },
    /// Wait, then look.
    Wait {
        /// How long, in seconds.
        seconds: f64,
    },
    /// Where the pointer is.
    CursorPosition,
    /// A closer look at a region, at the screen's full resolution.
    Zoom {
        /// The top left corner.
        from: Point,
        /// The bottom right one.
        to: Point,
    },
    /// The screen as text (its accessibility tree), where available.
    Describe,
}

/// The action names [`Action::parse`] reads, in order.
pub const ACTIONS: &[&str] = &[
    "screenshot",
    "left_click",
    "right_click",
    "middle_click",
    "double_click",
    "triple_click",
    "mouse_move",
    "left_click_drag",
    "left_mouse_down",
    "left_mouse_up",
    "scroll",
    "type",
    "key",
    "hold_key",
    "wait",
    "cursor_position",
    "zoom",
    "describe",
];

fn point(v: &Value) -> Option<Point> {
    match v {
        Value::Array(a) if a.len() == 2 => Some(Point::new(num(&a[0])?, num(&a[1])?)),
        Value::Object(o) => Some(Point::new(num(o.get("x")?)?, num(o.get("y")?)?)),
        _ => None,
    }
}

fn num(v: &Value) -> Option<i32> {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f.round() as i64))
            .and_then(|i| i32::try_from(i).ok()),
        Value::String(s) => s.trim().parse::<f64>().ok().map(|f| f.round() as i32),
        _ => None,
    }
}

fn seconds(v: Option<&Value>, default: f64) -> Result<f64, String> {
    let s = match v {
        None | Some(Value::Null) => default,
        Some(v) => v
            .as_f64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            .ok_or("`duration` must be a number of seconds")?,
    };
    if !s.is_finite() || s < 0.0 {
        return Err("`duration` must be a number of seconds".into());
    }
    Ok(s.min(MAX_WAIT))
}

impl Action {
    /// Reads the `computer` tool's input (Anthropic's shape, which the
    /// function tool for other models uses too): `action`, and
    /// `coordinate`, `start_coordinate`, `text`, `scroll_direction`,
    /// `scroll_amount`, `duration` and `region` as the action needs.
    /// Errors say what's wrong, for the model.
    pub fn parse(input: &Value) -> Result<Action, String> {
        let name = input
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing `action`: one of {}", ACTIONS.join(", ")))?;
        let at = || match input.get("coordinate") {
            None | Some(Value::Null) => Ok(None),
            Some(v) => point(v)
                .map(Some)
                .ok_or("`coordinate` must be [x, y], in pixels".to_string()),
        };
        let need_at =
            || at()?.ok_or_else(|| format!("`{name}` needs `coordinate`: [x, y], in pixels"));
        let text = || {
            input
                .get("text")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
                .map(str::to_string)
        };
        let need_text = |what: &str| text().ok_or_else(|| format!("`{name}` needs `text`: {what}"));
        let click = |button, count| -> Result<Action, String> {
            Ok(Action::Click {
                at: at()?,
                button,
                count,
                hold: text(),
            })
        };
        Ok(match name {
            "screenshot" => Action::Screenshot,
            "left_click" | "click" => click(Button::Left, 1)?,
            "right_click" => click(Button::Right, 1)?,
            "middle_click" => click(Button::Middle, 1)?,
            "double_click" => click(Button::Left, 2)?,
            "triple_click" => click(Button::Left, 3)?,
            "mouse_move" => Action::MouseMove { to: need_at()? },
            "left_click_drag" => {
                let start = input
                    .get("start_coordinate")
                    .and_then(point)
                    .ok_or("`left_click_drag` needs `start_coordinate`: [x, y]")?;
                Action::Drag {
                    path: vec![start, need_at()?],
                }
            }
            "left_mouse_down" => Action::MouseDown { at: at()? },
            "left_mouse_up" => Action::MouseUp { at: at()? },
            "scroll" => {
                let direction = input
                    .get("scroll_direction")
                    .and_then(Value::as_str)
                    .and_then(Direction::parse)
                    .ok_or("`scroll` needs `scroll_direction`: up, down, left or right")?;
                let amount = match input.get("scroll_amount") {
                    None | Some(Value::Null) => 3,
                    Some(v) => num(v)
                        .filter(|n| *n >= 0)
                        .ok_or("`scroll_amount` must be a whole number of steps")?
                        as u32,
                };
                Action::Scroll {
                    at: at()?,
                    direction,
                    amount: amount.clamp(1, MAX_SCROLL),
                    hold: text(),
                }
            }
            "type" => {
                let t = need_text("what to type")?;
                if t.chars().count() > MAX_TYPE {
                    return Err(format!(
                        "`type` takes at most {MAX_TYPE} characters at a time: split the text"
                    ));
                }
                Action::Type { text: t }
            }
            "key" => Action::Key {
                keys: need_text("the key or combination, like `Return` or `ctrl+s`")?,
            },
            "hold_key" => Action::HoldKey {
                keys: need_text("the keys to hold")?,
                seconds: seconds(input.get("duration"), 1.0)?,
            },
            "wait" => Action::Wait {
                seconds: seconds(input.get("duration"), 1.0)?,
            },
            "cursor_position" => Action::CursorPosition,
            "zoom" => {
                let r = input
                    .get("region")
                    .and_then(Value::as_array)
                    .filter(|a| a.len() == 4)
                    .and_then(|a| a.iter().map(num).collect::<Option<Vec<i32>>>())
                    .ok_or("`zoom` needs `region`: [x0, y0, x1, y1]")?;
                let (from, to) = (
                    Point::new(r[0].min(r[2]), r[1].min(r[3])),
                    Point::new(r[0].max(r[2]), r[1].max(r[3])),
                );
                if from.x == to.x || from.y == to.y {
                    return Err("`region` is empty".into());
                }
                Action::Zoom { from, to }
            }
            "describe" => Action::Describe,
            other => {
                return Err(format!(
                    "`{other}` isn't an action: one of {}",
                    ACTIONS.join(", ")
                ));
            }
        })
    }

    /// Reads an OpenAI computer-use action (`{"type": "click", "button":
    /// "left", "x": 10, "y": 20}`...). Scrolling in pixels becomes steps
    /// of about 100 pixels.
    pub fn from_openai(a: &Value) -> Result<Action, String> {
        let kind = a.get("type").and_then(Value::as_str).unwrap_or("");
        let xy = || -> Result<Point, String> {
            point(a).ok_or_else(|| format!("the `{kind}` action has no x and y"))
        };
        Ok(match kind {
            "screenshot" => Action::Screenshot,
            "click" => {
                let button = match a.get("button").and_then(Value::as_str).unwrap_or("left") {
                    "right" => Button::Right,
                    "wheel" | "middle" => Button::Middle,
                    "back" => Button::Back,
                    "forward" => Button::Forward,
                    _ => Button::Left,
                };
                Action::Click {
                    at: Some(xy()?),
                    button,
                    count: 1,
                    hold: None,
                }
            }
            "double_click" => Action::Click {
                at: Some(xy()?),
                button: Button::Left,
                count: 2,
                hold: None,
            },
            "move" => Action::MouseMove { to: xy()? },
            "drag" => {
                let path: Vec<Point> = a
                    .get("path")
                    .and_then(Value::as_array)
                    .map(|p| p.iter().filter_map(point).collect())
                    .unwrap_or_default();
                if path.len() < 2 {
                    return Err("a drag needs a path of two points or more".into());
                }
                Action::Drag { path }
            }
            "keypress" => {
                let keys: Vec<String> = a
                    .get("keys")
                    .and_then(Value::as_array)
                    .map(|k| {
                        k.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.to_ascii_lowercase())
                            .collect()
                    })
                    .unwrap_or_default();
                if keys.is_empty() {
                    return Err("a keypress needs keys".into());
                }
                Action::Key {
                    keys: keys.join("+"),
                }
            }
            "type" => Action::Type {
                text: a
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            },
            "scroll" => {
                let sx = a.get("scroll_x").and_then(num).unwrap_or(0);
                let sy = a.get("scroll_y").and_then(num).unwrap_or(0);
                let (direction, px) = if sy.abs() >= sx.abs() {
                    (
                        if sy < 0 {
                            Direction::Up
                        } else {
                            Direction::Down
                        },
                        sy,
                    )
                } else {
                    (
                        if sx < 0 {
                            Direction::Left
                        } else {
                            Direction::Right
                        },
                        sx,
                    )
                };
                Action::Scroll {
                    at: point(a),
                    direction,
                    amount: (px.unsigned_abs().div_ceil(100)).clamp(1, MAX_SCROLL),
                    hold: None,
                }
            }
            "wait" => Action::Wait { seconds: 1.0 },
            other => return Err(format!("unknown computer action `{other}`")),
        })
    }

    /// The action as OpenAI's computer-use tool writes it (for sending a
    /// conversation back). Actions it has no word for become the nearest
    /// one it has (a screenshot, for most).
    pub fn to_openai(&self) -> Value {
        let at = |p: &Option<Point>| p.unwrap_or(Point::new(0, 0));
        match self {
            Action::Click {
                at: p,
                button,
                count,
                ..
            } => {
                let p = at(p);
                if *count >= 2 {
                    json!({"type": "double_click", "x": p.x, "y": p.y})
                } else {
                    let b = match button {
                        Button::Middle => "wheel",
                        b => b.name(),
                    };
                    json!({"type": "click", "button": b, "x": p.x, "y": p.y})
                }
            }
            Action::MouseMove { to } => json!({"type": "move", "x": to.x, "y": to.y}),
            Action::Drag { path } => json!({
                "type": "drag",
                "path": path.iter().map(|p| json!({"x": p.x, "y": p.y})).collect::<Vec<_>>(),
            }),
            Action::Scroll {
                at: p,
                direction,
                amount,
                ..
            } => {
                let p = at(p);
                let px = *amount as i32 * 100;
                let (sx, sy) = match direction {
                    Direction::Up => (0, -px),
                    Direction::Down => (0, px),
                    Direction::Left => (-px, 0),
                    Direction::Right => (px, 0),
                };
                json!({"type": "scroll", "x": p.x, "y": p.y, "scroll_x": sx, "scroll_y": sy})
            }
            Action::Type { text } => json!({"type": "type", "text": text}),
            Action::Key { keys } => json!({
                "type": "keypress",
                "keys": keys.split('+').map(|k| k.to_ascii_uppercase()).collect::<Vec<_>>(),
            }),
            Action::Wait { .. } | Action::HoldKey { .. } => json!({"type": "wait"}),
            _ => json!({"type": "screenshot"}),
        }
    }

    /// The action as [`Action::parse`] reads it.
    pub fn to_input(&self) -> Value {
        let c = |p: &Point| json!([p.x, p.y]);
        let mut v = match self {
            Action::Screenshot => json!({"action": "screenshot"}),
            Action::Click {
                at,
                button,
                count,
                hold,
            } => {
                let name = match (button, count) {
                    (Button::Left, 2) => "double_click",
                    (Button::Left, 3) => "triple_click",
                    (Button::Right, _) => "right_click",
                    (Button::Middle, _) => "middle_click",
                    _ => "left_click",
                };
                let mut v = json!({"action": name});
                if let Some(p) = at {
                    v["coordinate"] = c(p);
                }
                if let Some(h) = hold {
                    v["text"] = h.clone().into();
                }
                v
            }
            Action::MouseMove { to } => json!({"action": "mouse_move", "coordinate": c(to)}),
            Action::Drag { path } => json!({
                "action": "left_click_drag",
                "start_coordinate": c(&path[0]),
                "coordinate": c(path.last().unwrap_or(&path[0])),
            }),
            Action::MouseDown { at } | Action::MouseUp { at } => {
                let name = if matches!(self, Action::MouseDown { .. }) {
                    "left_mouse_down"
                } else {
                    "left_mouse_up"
                };
                let mut v = json!({"action": name});
                if let Some(p) = at {
                    v["coordinate"] = c(p);
                }
                v
            }
            Action::Scroll {
                at,
                direction,
                amount,
                hold,
            } => {
                let mut v = json!({"action": "scroll", "scroll_direction": direction.name(), "scroll_amount": amount});
                if let Some(p) = at {
                    v["coordinate"] = c(p);
                }
                if let Some(h) = hold {
                    v["text"] = h.clone().into();
                }
                v
            }
            Action::Type { text } => json!({"action": "type", "text": text}),
            Action::Key { keys } => json!({"action": "key", "text": keys}),
            Action::HoldKey { keys, seconds } => {
                json!({"action": "hold_key", "text": keys, "duration": seconds})
            }
            Action::Wait { seconds } => json!({"action": "wait", "duration": seconds}),
            Action::CursorPosition => json!({"action": "cursor_position"}),
            Action::Zoom { from, to } => {
                json!({"action": "zoom", "region": [from.x, from.y, to.x, to.y]})
            }
            Action::Describe => json!({"action": "describe"}),
        };
        if v.is_null() {
            v = json!({});
        }
        v
    }

    /// Its name ([`ACTIONS`]).
    pub fn name(&self) -> &'static str {
        match self {
            Action::Screenshot => "screenshot",
            Action::Click {
                button: Button::Right,
                ..
            } => "right_click",
            Action::Click {
                button: Button::Middle,
                ..
            } => "middle_click",
            Action::Click { count: 2, .. } => "double_click",
            Action::Click { count: 3, .. } => "triple_click",
            Action::Click { .. } => "left_click",
            Action::MouseMove { .. } => "mouse_move",
            Action::Drag { .. } => "left_click_drag",
            Action::MouseDown { .. } => "left_mouse_down",
            Action::MouseUp { .. } => "left_mouse_up",
            Action::Scroll { .. } => "scroll",
            Action::Type { .. } => "type",
            Action::Key { .. } => "key",
            Action::HoldKey { .. } => "hold_key",
            Action::Wait { .. } => "wait",
            Action::CursorPosition => "cursor_position",
            Action::Zoom { .. } => "zoom",
            Action::Describe => "describe",
        }
    }

    /// Whether it only looks (changes nothing on the screen).
    pub fn looks_only(&self) -> bool {
        matches!(
            self,
            Action::Screenshot
                | Action::Wait { .. }
                | Action::CursorPosition
                | Action::Zoom { .. }
                | Action::Describe
        )
    }

    /// Whether it sends keystrokes (text or keys).
    pub fn types(&self) -> bool {
        matches!(
            self,
            Action::Type { .. } | Action::Key { .. } | Action::HoldKey { .. }
        )
    }

    /// One line for people: `left_click (10, 20)`, `type "hello"`.
    pub fn summary(&self) -> String {
        let p = |p: &Option<Point>| match p {
            Some(p) => format!(" ({}, {})", p.x, p.y),
            None => String::new(),
        };
        let quoted = |t: &str| {
            let one: String = t.chars().take(60).collect();
            let one = one.replace(['\n', '\r'], "⏎");
            if t.chars().count() > 60 {
                format!("\"{one}…\"")
            } else {
                format!("\"{one}\"")
            }
        };
        match self {
            Action::Click { at, hold, .. } => {
                let mut s = format!("{}{}", self.name(), p(at));
                if let Some(h) = hold {
                    s.push_str(&format!(" holding {h}"));
                }
                s
            }
            Action::MouseMove { to } => format!("mouse_move{}", p(&Some(*to))),
            Action::Drag { path } => format!(
                "drag ({}, {}) to ({}, {})",
                path[0].x,
                path[0].y,
                path[path.len() - 1].x,
                path[path.len() - 1].y
            ),
            Action::MouseDown { at } | Action::MouseUp { at } => {
                format!("{}{}", self.name(), p(at))
            }
            Action::Scroll {
                at,
                direction,
                amount,
                ..
            } => format!("scroll {} {amount}{}", direction.name(), p(at)),
            Action::Type { text } => format!("type {}", quoted(text)),
            Action::Key { keys } => format!("key {keys}"),
            Action::HoldKey { keys, seconds } => format!("hold_key {keys} {seconds}s"),
            Action::Wait { seconds } => format!("wait {seconds}s"),
            Action::Zoom { from, to } => {
                format!("zoom ({}, {})-({}, {})", from.x, from.y, to.x, to.y)
            }
            _ => self.name().to_string(),
        }
    }
}

/// The JSON Schema of the `computer` function tool's input (for models
/// without a computer tool of their own).
pub fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ACTIONS,
                "description": "What to do. screenshot: look at the screen. left_click, right_click, middle_click, double_click, triple_click: click at `coordinate` (or where the pointer is), holding the keys in `text` if given. mouse_move: move to `coordinate`. left_click_drag: drag from `start_coordinate` to `coordinate`. left_mouse_down, left_mouse_up: press or release the left button. scroll: scroll `scroll_amount` steps in `scroll_direction` at `coordinate`. type: type `text`. key: press a key or combination in `text` (xdotool names: Return, Tab, Escape, BackSpace, ctrl+a, alt+F4, super). hold_key: hold the keys in `text` for `duration` seconds. wait: wait `duration` seconds, then look. cursor_position: where the pointer is. zoom: a closer look at `region` [x0, y0, x1, y1], at full resolution. describe: the screen as text (its accessibility tree), where available."
            },
            "coordinate": {
                "type": "array", "items": {"type": "integer"}, "minItems": 2, "maxItems": 2,
                "description": "[x, y] in pixels of the screenshot, from its top left corner"
            },
            "start_coordinate": {
                "type": "array", "items": {"type": "integer"}, "minItems": 2, "maxItems": 2,
                "description": "Where a left_click_drag starts: [x, y]"
            },
            "text": {
                "type": "string",
                "description": "The text to type, the key or combination to press, or the keys to hold while clicking or scrolling"
            },
            "scroll_direction": {"type": "string", "enum": ["up", "down", "left", "right"]},
            "scroll_amount": {"type": "integer", "minimum": 1, "maximum": MAX_SCROLL, "description": "Steps to scroll (default 3)"},
            "duration": {"type": "number", "minimum": 0, "maximum": MAX_WAIT, "description": "Seconds, for wait and hold_key"},
            "region": {
                "type": "array", "items": {"type": "integer"}, "minItems": 4, "maxItems": 4,
                "description": "For zoom: [x0, y0, x1, y1]"
            }
        },
        "required": ["action"]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_action() {
        let cases = [
            (json!({"action": "screenshot"}), Action::Screenshot),
            (
                json!({"action": "left_click", "coordinate": [1, 2]}),
                Action::Click {
                    at: Some(Point::new(1, 2)),
                    button: Button::Left,
                    count: 1,
                    hold: None,
                },
            ),
            (
                json!({"action": "right_click"}),
                Action::Click {
                    at: None,
                    button: Button::Right,
                    count: 1,
                    hold: None,
                },
            ),
            (
                json!({"action": "triple_click", "coordinate": [3.6, "4"], "text": "shift"}),
                Action::Click {
                    at: Some(Point::new(4, 4)),
                    button: Button::Left,
                    count: 3,
                    hold: Some("shift".into()),
                },
            ),
            (
                json!({"action": "left_click_drag", "start_coordinate": [0, 0], "coordinate": [5, 5]}),
                Action::Drag {
                    path: vec![Point::new(0, 0), Point::new(5, 5)],
                },
            ),
            (
                json!({"action": "scroll", "coordinate": [9, 9], "scroll_direction": "down"}),
                Action::Scroll {
                    at: Some(Point::new(9, 9)),
                    direction: Direction::Down,
                    amount: 3,
                    hold: None,
                },
            ),
            (
                json!({"action": "type", "text": "hi"}),
                Action::Type { text: "hi".into() },
            ),
            (
                json!({"action": "key", "text": "ctrl+s"}),
                Action::Key {
                    keys: "ctrl+s".into(),
                },
            ),
            (
                json!({"action": "wait", "duration": 500}),
                Action::Wait { seconds: MAX_WAIT },
            ),
            (
                json!({"action": "zoom", "region": [10, 10, 0, 0]}),
                Action::Zoom {
                    from: Point::new(0, 0),
                    to: Point::new(10, 10),
                },
            ),
        ];
        for (input, want) in cases {
            let got = Action::parse(&input).unwrap();
            assert_eq!(got, want, "{input}");
            // And back.
            assert_eq!(Action::parse(&got.to_input()).unwrap(), want);
        }
    }

    #[test]
    fn errors_say_what_is_missing() {
        let e = Action::parse(&json!({"action": "mouse_move"})).unwrap_err();
        assert!(e.contains("coordinate"), "{e}");
        let e = Action::parse(&json!({"action": "type"})).unwrap_err();
        assert!(e.contains("text"), "{e}");
        let e = Action::parse(&json!({"action": "fly"})).unwrap_err();
        assert!(e.contains("screenshot"), "{e}");
        assert!(Action::parse(&json!({})).is_err());
        let long = "a".repeat(MAX_TYPE + 1);
        assert!(Action::parse(&json!({"action": "type", "text": long})).is_err());
        assert!(Action::parse(&json!({"action": "zoom", "region": [1, 1, 1, 5]})).is_err());
    }

    #[test]
    fn openai_round_trip() {
        let cases = [
            json!({"type": "click", "button": "right", "x": 3, "y": 4}),
            json!({"type": "double_click", "x": 3, "y": 4}),
            json!({"type": "move", "x": 3, "y": 4}),
            json!({"type": "drag", "path": [{"x": 1, "y": 1}, {"x": 2, "y": 2}, {"x": 3, "y": 3}]}),
            json!({"type": "keypress", "keys": ["CTRL", "L"]}),
            json!({"type": "type", "text": "hello"}),
            json!({"type": "scroll", "x": 5, "y": 6, "scroll_x": 0, "scroll_y": 300}),
            json!({"type": "screenshot"}),
            json!({"type": "wait"}),
        ];
        for c in cases {
            let a = Action::from_openai(&c).unwrap();
            assert_eq!(a.to_openai(), c, "{a:?}");
        }
        let up = Action::from_openai(
            &json!({"type": "scroll", "x": 0, "y": 0, "scroll_x": 0, "scroll_y": -50}),
        )
        .unwrap();
        assert!(matches!(
            up,
            Action::Scroll {
                direction: Direction::Up,
                amount: 1,
                ..
            }
        ));
        assert!(Action::from_openai(&json!({"type": "drag", "path": [{"x": 1, "y": 1}]})).is_err());
    }

    #[test]
    fn kinds_and_summaries() {
        assert!(Action::Screenshot.looks_only());
        assert!(!Action::Type { text: "x".into() }.looks_only());
        assert!(Action::Key { keys: "a".into() }.types());
        let s = Action::Type {
            text: "line\nnext".repeat(20),
        }
        .summary();
        assert!(
            s.starts_with("type \"line⏎next") && s.ends_with("…\""),
            "{s}"
        );
        assert_eq!(
            Action::Click {
                at: Some(Point::new(1, 2)),
                button: Button::Left,
                count: 2,
                hold: None
            }
            .summary(),
            "double_click (1, 2)"
        );
    }

    #[test]
    fn schema_names_every_action() {
        let s = schema();
        let names: Vec<&str> = s["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(names, ACTIONS);
    }
}
