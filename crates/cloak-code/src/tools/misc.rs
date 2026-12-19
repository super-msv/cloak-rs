//! The to-do list and skills.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Context, Output, Tool};
use crate::model::ToolSpec;
use crate::permissions::Kind;

/// One item of the to-do list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Todo {
    /// What.
    pub content: String,
    /// `pending`, `in_progress` or `completed`.
    pub status: String,
}

/// The list as plain lines (`✓` done, `◐` in progress, `○` to do).
pub fn render(todos: &[Todo]) -> String {
    todos
        .iter()
        .map(|t| {
            let mark = match t.status.as_str() {
                "completed" => "✓",
                "in_progress" => "◐",
                _ => "○",
            };
            format!("{mark} {}", t.content)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Replaces the to-do list.
pub struct TodoTool;

#[async_trait::async_trait]
impl Tool for TodoTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "todo".into(),
            description: "Keep a to-do list for multi-step work: send the whole list each time, \
                each item `pending`, `in_progress` (one at a time) or `completed`. The user sees it."
                .into(),
            schema: json!({"type": "object", "properties": {
                "todos": {"type": "array", "items": {"type": "object", "properties": {
                    "content": {"type": "string"},
                    "status": {"type": "string", "enum": ["pending", "in_progress", "completed"]},
                }, "required": ["content", "status"]}},
            }, "required": ["todos"]}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn summary(&self, _input: &Value) -> String {
        "Update to-dos".into()
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let todos: Vec<Todo> = match serde_json::from_value(input["todos"].clone()) {
            Ok(t) => t,
            Err(e) => return Output::error(format!("bad to-do list: {e}")),
        };
        let done = todos.iter().filter(|t| t.status == "completed").count();
        let n = todos.len();
        *ctx.todos.lock().unwrap() = todos;
        Output::ok(format!("to-do list updated ({done}/{n} done)"))
    }
}

/// Loads a skill's instructions.
pub struct SkillTool;

#[async_trait::async_trait]
impl Tool for SkillTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "skill".into(),
            description: "Load a skill's full instructions by name (the system prompt lists the \
                skills and when to use them)."
                .into(),
            schema: json!({"type": "object", "properties": {
                "name": {"type": "string"},
            }, "required": ["name"]}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn summary(&self, input: &Value) -> String {
        format!("Skill {}", input["name"].as_str().unwrap_or("?"))
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let name = input["name"].as_str().unwrap_or("");
        match ctx.skills.iter().find(|s| s.name == name) {
            Some(s) => match s.body() {
                Ok(body) => Output::ok(body),
                Err(e) => Output::error(e),
            },
            None => Output::error(format!(
                "no skill named `{name}` (there are: {})",
                ctx.skills
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}
