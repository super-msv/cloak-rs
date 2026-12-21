//! What a backend does: show its pixels, take low-level input. The
//! [`crate::Computer`] above it turns the model's actions into these.

use crate::action::{Button, Point};
use crate::frame::Frame;
use crate::keys::Key;

/// One low-level input, in the screen's own pixels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    /// Move the pointer here.
    Move(Point),
    /// Press a button (where the pointer is).
    Press(Button),
    /// Let it go.
    Release(Button),
    /// Press a key (and keep it down).
    KeyDown(Key),
    /// Let it go.
    KeyUp(Key),
    /// Type text, however the backend types best.
    Text(String),
    /// Turn the wheel: steps across (right is positive) and down (down is
    /// positive).
    Wheel {
        /// Steps right (negative: left).
        dx: i32,
        /// Steps down (negative: up).
        dy: i32,
    },
}

/// Whose screen it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A sandboxed desktop of its own (a virtual display, or a private
    /// browser): nothing of yours is on it.
    Sandbox,
    /// Your own screen: everything on it goes to the model.
    Real,
    /// A test's.
    Fake,
}

/// A screen to look at and drive.
#[async_trait::async_trait]
pub trait Screen: Send + Sync {
    /// What it is, for people: `a sandboxed desktop (Xvfb :12)`.
    fn label(&self) -> String;

    /// Whose it is.
    fn kind(&self) -> Kind;

    /// Its size, in pixels.
    async fn size(&self) -> Result<(u32, u32), String>;

    /// Its pixels now.
    async fn capture(&self) -> Result<Frame, String>;

    /// Does these, in order.
    async fn send(&self, inputs: &[Input]) -> Result<(), String>;

    /// Where the pointer is.
    async fn pointer(&self) -> Result<Point, String>;

    /// The screen as text (its accessibility tree: windows, buttons,
    /// fields and their text), for models that can't see images. None:
    /// this backend has none.
    async fn text(&self) -> Result<Option<String>, String> {
        Ok(None)
    }

    /// What happened besides (a link to another site stopped, a page
    /// still loading), since last asked: for the model.
    fn take_notes(&self) -> Vec<String> {
        Vec::new()
    }
}

/// A screen for tests: remembers its input, shows one colour that
/// changes with every input, and its pointer where it was moved.
pub struct FakeScreen {
    size: (u32, u32),
    inputs: std::sync::Mutex<Vec<Input>>,
    pointer: std::sync::Mutex<Point>,
    text: Option<String>,
}

impl FakeScreen {
    /// A screen of this size.
    pub fn new(width: u32, height: u32) -> FakeScreen {
        FakeScreen {
            size: (width, height),
            inputs: Default::default(),
            pointer: std::sync::Mutex::new(Point::new(0, 0)),
            text: None,
        }
    }

    /// With this accessibility text.
    pub fn with_text(mut self, text: &str) -> FakeScreen {
        self.text = Some(text.to_string());
        self
    }

    /// The input so far.
    pub fn inputs(&self) -> Vec<Input> {
        self.inputs.lock().unwrap().clone()
    }

    /// Forgets the input so far.
    pub fn clear(&self) {
        self.inputs.lock().unwrap().clear();
    }
}

#[async_trait::async_trait]
impl Screen for FakeScreen {
    fn label(&self) -> String {
        format!("a test screen ({}×{})", self.size.0, self.size.1)
    }

    fn kind(&self) -> Kind {
        Kind::Fake
    }

    async fn size(&self) -> Result<(u32, u32), String> {
        Ok(self.size)
    }

    async fn capture(&self) -> Result<Frame, String> {
        let n = self.inputs.lock().unwrap().len() as u8;
        Ok(Frame::solid(
            self.size.0,
            self.size.1,
            [n.wrapping_mul(40), 128, 255 - n],
        ))
    }

    async fn send(&self, inputs: &[Input]) -> Result<(), String> {
        for i in inputs {
            if let Input::Move(p) = i {
                *self.pointer.lock().unwrap() = *p;
            }
        }
        self.inputs.lock().unwrap().extend_from_slice(inputs);
        Ok(())
    }

    async fn pointer(&self) -> Result<Point, String> {
        Ok(*self.pointer.lock().unwrap())
    }

    async fn text(&self) -> Result<Option<String>, String> {
        Ok(self.text.clone())
    }
}
