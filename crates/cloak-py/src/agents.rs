//! cloak-agents for Python (`cloak.agents`): the egress policy and audit
//! log, the exfiltration guard, the credential broker, memory, and every
//! agent tool through one registry. JSON crosses the boundary as text; the
//! Python layer in `python/cloak/agents.py` parses it.

use std::path::PathBuf;
use std::sync::Arc;

use cloak_agents::egress::{Egress, Permit, Profile, Profiles, Request};
use cloak_agents::memory::{Memory, Provenance};
use cloak_agents::secrets::{Broker, NewSecret};
use cloak_agents::tool::{BoxFuture, Confirm, Context, Group, Refuse, Registry};
use cloak_agents::{Error, Session};
use pyo3::create_exception;
use pyo3::prelude::*;

use crate::send::wait;
use crate::{CloakError, ConfigError};

create_exception!(
    _cloak,
    Refused,
    CloakError,
    "The agent's policy refused, or the user said no."
);

fn dir() -> PyResult<PathBuf> {
    cloak_agents::default_dir()
        .ok_or_else(|| ConfigError::new_err("no folder for settings: set CLOAK_CONFIG_DIR"))
}

fn to_py(e: Error) -> PyErr {
    match e {
        Error::Denied(m) => Refused::new_err(m),
        Error::Invalid(m) => ConfigError::new_err(m),
        Error::Failed(m) => CloakError::new_err(m),
    }
}

fn json(v: &impl serde::Serialize) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

/// Asks with a Python callable (question -> bool).
struct PyConfirm(Py<PyAny>);

impl Confirm for PyConfirm {
    fn confirm<'a>(&'a self, question: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            Python::attach(|py| {
                self.0
                    .call1(py, (question,))
                    .and_then(|r| r.is_truthy(py))
                    .unwrap_or(false)
            })
        })
    }
}

fn confirmer(confirm: Option<Py<PyAny>>) -> Arc<dyn Confirm> {
    match confirm {
        Some(c) => Arc::new(PyConfirm(c)),
        None => Arc::new(Refuse),
    }
}

/// An agent session with its tools: `call(name, args)` runs one, inside
/// the agent's policy, as an MCP client would.
#[pyclass(frozen, module = "cloak._cloak")]
pub struct AgentTools {
    registry: Arc<Registry>,
    ctx: Context,
}

#[pymethods]
impl AgentTools {
    #[new]
    #[pyo3(signature = (agent="default", tools="default", confirm=None))]
    fn new(agent: &str, tools: &str, confirm: Option<Py<PyAny>>) -> PyResult<AgentTools> {
        cloak_agents::valid_name(agent).map_err(ConfigError::new_err)?;
        let groups = Group::parse_list(tools).map_err(ConfigError::new_err)?;
        cloak_agents::web::install_default();
        let egress = Egress::new(&dir()?, Arc::new(Session::new(agent))).map_err(to_py)?;
        let ctx = Context::new(egress)
            .with_confirm(confirmer(confirm))
            .with_link(Arc::new(cloak_agents::link::DefaultLink::new()));
        Ok(AgentTools {
            registry: Arc::new(Registry::with_groups(&groups)),
            ctx,
        })
    }

    /// The tools, as MCP's tools/list describes them (JSON).
    fn list(&self) -> String {
        let tools: Vec<_> = self
            .registry
            .tools()
            .iter()
            .map(|t| cloak_agents::tool::describe(&**t))
            .collect();
        json(&tools)
    }

    /// Runs a tool with JSON arguments; returns its JSON result.
    fn call(&self, py: Python<'_>, name: String, args: String) -> PyResult<String> {
        let args: serde_json::Value =
            serde_json::from_str(&args).map_err(|e| ConfigError::new_err(e.to_string()))?;
        let (registry, ctx) = (self.registry.clone(), self.ctx.clone());
        let out = wait(
            py,
            async move { Ok(registry.call(&name, args, &ctx).await) },
        )?;
        out.map(|v| json(&v)).map_err(to_py)
    }

    /// The session's ID, usage and taint (JSON).
    fn session(&self) -> String {
        let s = self.ctx.session();
        json(&serde_json::json!({
            "agent": s.agent(), "session": s.id(), "used": s.usage(), "tainted": s.tainted(),
        }))
    }

    /// Marks the session as having read untrusted content from `source`.
    fn taint(&self, source: &str) {
        self.ctx.session().taint(source);
    }

    /// Notes URLs the user gave (they don't count as new hosts).
    fn note_given(&self, text: &str) {
        self.ctx.session().note_given(text);
    }
}

/// An agent session's egress policy, for requests your own code makes.
#[pyclass(frozen, module = "cloak._cloak")]
pub struct AgentEgress {
    egress: Egress,
    confirm: Arc<dyn Confirm>,
}

#[pymethods]
impl AgentEgress {
    #[new]
    #[pyo3(signature = (agent="default", confirm=None))]
    fn new(agent: &str, confirm: Option<Py<PyAny>>) -> PyResult<AgentEgress> {
        cloak_agents::valid_name(agent).map_err(ConfigError::new_err)?;
        Ok(AgentEgress {
            egress: Egress::new(&dir()?, Arc::new(Session::new(agent))).map_err(to_py)?,
            confirm: confirmer(confirm),
        })
    }

    /// The route to use (`vpn`, `vpn:ch`, `tor`): the profile's first.
    #[getter]
    fn route(&self) -> String {
        self.egress.route().name()
    }

    /// Checks a request (asking `confirm` when it should); raises Refused.
    #[pyo3(signature = (url, method="GET", tool="python"))]
    fn check(
        &self,
        py: Python<'_>,
        url: String,
        method: &str,
        tool: &str,
    ) -> PyResult<AgentPermit> {
        let (egress, confirm) = (self.egress.clone(), self.confirm.clone());
        let (method, tool) = (method.to_string(), tool.to_string());
        let permit = wait(py, async move {
            let route = egress.route();
            Ok(egress
                .authorize(&Request::new(&tool, &method, &url, route), &*confirm)
                .await)
        })?
        .map_err(to_py)?;
        Ok(AgentPermit {
            permit: std::sync::Mutex::new(Some(permit)),
        })
    }

    /// Marks the session as having read untrusted content.
    fn taint(&self, source: &str) {
        self.egress.session().taint(source);
    }

    /// Takes known credential values out of `text`.
    fn scrub(&self, text: &str) -> String {
        self.egress.scrubber().scrub(text)
    }
}

/// Leave for one request: `finish(bytes)` or `fail(bytes, why)` when done.
#[pyclass(frozen, module = "cloak._cloak")]
pub struct AgentPermit {
    permit: std::sync::Mutex<Option<Permit>>,
}

#[pymethods]
impl AgentPermit {
    /// Bytes the session may still move, if it has a budget.
    #[getter]
    fn bytes_left(&self) -> Option<u64> {
        self.permit
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Permit::bytes_left)
    }

    /// The request is done.
    #[pyo3(signature = (bytes=0))]
    fn finish(&self, bytes: u64) {
        if let Some(p) = self.permit.lock().unwrap().take() {
            p.finish(bytes);
        }
    }

    /// The request failed.
    #[pyo3(signature = (bytes=0, why="failed"))]
    fn fail(&self, bytes: u64, why: &str) {
        if let Some(p) = self.permit.lock().unwrap().take() {
            p.fail(bytes, why);
        }
    }
}

/// The audit log (JSON lines' worth, as a list).
#[pyfunction]
#[pyo3(signature = (agent=None, since=None, limit=100))]
pub fn agents_log(agent: Option<String>, since: Option<String>, limit: usize) -> PyResult<String> {
    let since = since
        .map(|s| cloak_agents::parse_since(&s, cloak_agents::now()))
        .transpose()
        .map_err(ConfigError::new_err)?;
    let read = cloak_agents::audit::AuditLog::new(&dir()?)
        .read(&cloak_agents::audit::Filter {
            agent,
            session: None,
            since,
            limit: Some(limit),
        })
        .map_err(|e| CloakError::new_err(e.to_string()))?;
    Ok(json(
        &serde_json::json!({"entries": read.entries, "problems": read.problems}),
    ))
}

/// The guard's findings for a URL or a text (JSON).
#[pyfunction]
#[pyo3(signature = (url=None, text=None))]
pub fn agents_guard(url: Option<String>, text: Option<String>) -> PyResult<String> {
    let scrub = Broker::load(&dir()?)
        .map_err(CloakError::new_err)?
        .scrubber();
    let mut f = Vec::new();
    if let Some(u) = url {
        f.extend(cloak_agents::guard::check_url(&u, Some(&scrub)));
    }
    if let Some(t) = text {
        f.extend(cloak_agents::guard::check_text(&t, Some(&scrub)));
    }
    Ok(json(&f))
}

/// An agent's profile (JSON).
#[pyfunction]
pub fn agents_profile(agent: &str) -> PyResult<String> {
    Ok(json(
        &Profiles::load(&dir()?)
            .map_err(CloakError::new_err)?
            .get(agent),
    ))
}

/// Sets an agent's profile from JSON (missing fields: the defaults).
#[pyfunction]
pub fn agents_set_profile(agent: String, profile: String) -> PyResult<()> {
    let p: Profile =
        serde_json::from_str(&profile).map_err(|e| ConfigError::new_err(e.to_string()))?;
    Profiles::update(&dir()?, |all| {
        all.profiles.insert(agent, p);
        Ok(())
    })
    .map_err(ConfigError::new_err)
}

/// Adds a credential.
#[pyfunction]
#[pyo3(signature = (name, value, hosts, header="Authorization", prefix="", methods=vec!["GET".to_string()], agents=Vec::new()))]
pub fn agents_secret_add(
    name: &str,
    value: &str,
    hosts: Vec<String>,
    header: &str,
    prefix: &str,
    methods: Vec<String>,
    agents: Vec<String>,
) -> PyResult<()> {
    Broker::load(&dir()?)
        .and_then(|mut b| {
            b.add(
                NewSecret::new(name, &hosts)
                    .header(header)
                    .prefix(prefix)
                    .methods(&methods)
                    .agents(&agents),
                value,
            )
        })
        .map_err(ConfigError::new_err)
}

/// The credentials, without values (JSON).
#[pyfunction]
pub fn agents_secret_list() -> PyResult<String> {
    Ok(json(
        &Broker::load(&dir()?).map_err(CloakError::new_err)?.list(),
    ))
}

/// Removes a credential.
#[pyfunction]
pub fn agents_secret_remove(name: &str) -> PyResult<bool> {
    Broker::load(&dir()?)
        .and_then(|mut b| b.remove(name))
        .map_err(CloakError::new_err)
}

/// The header for a credential on a request, if it's bound to it.
#[pyfunction]
#[pyo3(signature = (name, url, method="GET", agent="default"))]
pub fn agents_secret_header(
    name: &str,
    url: &str,
    method: &str,
    agent: &str,
) -> PyResult<(String, String)> {
    let u = reqwest::Url::parse(url).map_err(|e| ConfigError::new_err(e.to_string()))?;
    let h = Broker::load(&dir()?)
        .map_err(CloakError::new_err)?
        .authorize(name, agent, method, &u)
        .map_err(Refused::new_err)?;
    Ok((h.name.clone(), h.value.to_string()))
}

/// `text` without any credential's value.
#[pyfunction]
pub fn agents_scrub(text: &str) -> PyResult<String> {
    Ok(Broker::load(&dir()?)
        .map_err(CloakError::new_err)?
        .scrubber()
        .scrub(text))
}

/// An agent's memory.
#[pyclass(module = "cloak._cloak")]
pub struct AgentMemory {
    memory: Memory,
}

fn provenance(source: &str, url: Option<&str>) -> PyResult<Provenance> {
    Provenance::parse(source, url).map_err(ConfigError::new_err)
}

fn ttl(t: Option<&str>) -> PyResult<Option<u64>> {
    t.map(cloak_agents::parse_duration)
        .transpose()
        .map_err(ConfigError::new_err)
}

#[pymethods]
impl AgentMemory {
    #[new]
    #[pyo3(signature = (agent="default"))]
    fn new(agent: &str) -> PyResult<AgentMemory> {
        Ok(AgentMemory {
            memory: Memory::open(&dir()?, agent).map_err(ConfigError::new_err)?,
        })
    }

    #[pyo3(signature = (key, value, source="user", source_url=None, ttl=None))]
    fn put(
        &mut self,
        key: &str,
        value: &str,
        source: &str,
        source_url: Option<&str>,
        ttl: Option<&str>,
    ) -> PyResult<String> {
        let p = provenance(source, source_url)?;
        let t = self::ttl(ttl)?;
        self.memory
            .put(key, value, p, t)
            .map(|e| json(&e))
            .map_err(ConfigError::new_err)
    }

    fn get(&self, key: &str) -> Option<String> {
        self.memory.get(key).map(json)
    }

    #[pyo3(signature = (text, tags=Vec::new(), source="user", source_url=None, ttl=None))]
    fn note(
        &mut self,
        text: &str,
        tags: Vec<String>,
        source: &str,
        source_url: Option<&str>,
        ttl: Option<&str>,
    ) -> PyResult<String> {
        let p = provenance(source, source_url)?;
        let t = self::ttl(ttl)?;
        let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
        self.memory
            .note(text, &tags, p, t)
            .map(|e| json(&e))
            .map_err(ConfigError::new_err)
    }

    #[pyo3(signature = (query, limit=10))]
    fn search(&self, query: &str, limit: usize) -> String {
        json(&self.memory.search(query, limit))
    }

    fn list(&self) -> String {
        json(&self.memory.list())
    }

    fn remove(&mut self, key_or_id: &str) -> PyResult<bool> {
        self.memory.remove(key_or_id).map_err(CloakError::new_err)
    }

    fn clear(&mut self) -> PyResult<usize> {
        self.memory.clear().map_err(CloakError::new_err)
    }
}

/// Registers this module's classes and functions.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentTools>()?;
    m.add_class::<AgentEgress>()?;
    m.add_class::<AgentPermit>()?;
    m.add_class::<AgentMemory>()?;
    m.add_function(wrap_pyfunction!(agents_log, m)?)?;
    m.add_function(wrap_pyfunction!(agents_guard, m)?)?;
    m.add_function(wrap_pyfunction!(agents_profile, m)?)?;
    m.add_function(wrap_pyfunction!(agents_set_profile, m)?)?;
    m.add_function(wrap_pyfunction!(agents_secret_add, m)?)?;
    m.add_function(wrap_pyfunction!(agents_secret_list, m)?)?;
    m.add_function(wrap_pyfunction!(agents_secret_remove, m)?)?;
    m.add_function(wrap_pyfunction!(agents_secret_header, m)?)?;
    m.add_function(wrap_pyfunction!(agents_scrub, m)?)?;
    m.add("Refused", m.py().get_type::<Refused>())?;
    Ok(())
}
