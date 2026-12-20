//! Devices commands may use, without lifting the sandbox: none by
//! default. `[sandbox] allow = ["gpu"]` (or `/sandbox allow gpu` for the
//! session, or `"devices": ["gpu"]` on one command, asked first) lets
//! commands reach a named group of devices, or one device by its path.
//!
//! | Group | Linux | macOS |
//! |---|---|---|
//! | `gpu` | `/dev/nvidia*` (`nvidiactl`, `nvidia-uvm`, `nvidia-modeset`, `nvidia-caps`), `/dev/kfd`, `/dev/dri`; read-only: the GPUs' own folders in `/sys`, their drivers' modules, `/proc/driver/nvidia` | Metal (the GPU's IOKit user clients, the shader compiler) |
//! | `audio` | `/dev/snd`, the PipeWire and PulseAudio sockets | Core Audio |
//! | `camera` | `/dev/video*`, `/dev/media*` | not available (camera access is granted per app by the system) |
//! | `serial` | `/dev/ttyUSB*`, `/dev/ttyACM*` | `/dev/cu.*`, `/dev/tty.*` |
//! | `usb` | `/dev/bus/usb` | the USB IOKit user clients |
//! | `display` | the Wayland socket, or the X11 socket and its cookie | not available (the window server stays closed) |
//! | `kvm` | `/dev/kvm` | not available |
//! | `/dev/...` | that device (or folder of them) | that device |
//!
//! Only devices that exist are shown; whatever can be is read-only (the
//! `/sys` folders, the X11 cookie). Everything else holds as before: the
//! network, the files, the other devices.
//!
//! On Linux this works in the full sandbox (it builds `/dev` and `/sys`
//! from nothing, so an allowed group is bound in); in the restricted one
//! commands see every device anyway (Landlock can't hide devices, only
//! limit writes), and an allowed group adds only its sockets and
//! variables.
//!
//! ```
//! use cloak_code::sandbox::devices::{Allow, Group};
//!
//! assert_eq!(Allow::parse("gpu").unwrap(), Allow::Group(Group::Gpu));
//! # #[cfg(unix)] // device paths are Unix's
//! assert_eq!(Allow::parse("/dev/ttyUSB0").unwrap().name(), "/dev/ttyUSB0");
//! assert!(Allow::parse("/etc/passwd").is_err());
//! assert!(Allow::parse("everything").is_err());
//! ```

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A named group of devices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    /// Graphics and compute: NVIDIA, AMD, Intel; Metal on macOS.
    Gpu,
    /// Sound cards, PipeWire, PulseAudio.
    Audio,
    /// Cameras (video capture).
    Camera,
    /// USB serial adapters (`ttyUSB`, `ttyACM`).
    Serial,
    /// Raw USB devices (`/dev/bus/usb`).
    Usb,
    /// The Wayland or X11 display, for GUI test runs.
    Display,
    /// Hardware virtualisation (`/dev/kvm`).
    Kvm,
}

impl Group {
    /// Every group.
    pub const ALL: [Group; 7] = [
        Group::Gpu,
        Group::Audio,
        Group::Camera,
        Group::Serial,
        Group::Usb,
        Group::Display,
        Group::Kvm,
    ];

    /// Its name in settings and commands.
    pub fn name(self) -> &'static str {
        match self {
            Group::Gpu => "gpu",
            Group::Audio => "audio",
            Group::Camera => "camera",
            Group::Serial => "serial",
            Group::Usb => "usb",
            Group::Display => "display",
            Group::Kvm => "kvm",
        }
    }

    /// By name (any case).
    pub fn parse(s: &str) -> Option<Group> {
        Group::ALL
            .into_iter()
            .find(|g| g.name().eq_ignore_ascii_case(s.trim()))
    }

    /// What it lets commands use, in a few words.
    pub fn about(self) -> &'static str {
        match self {
            Group::Gpu => "the GPU (CUDA, ROCm, Vulkan, OpenCL, Metal)",
            Group::Audio => "sound (ALSA, PipeWire, PulseAudio)",
            Group::Camera => "cameras",
            Group::Serial => "USB serial adapters",
            Group::Usb => "raw USB devices",
            Group::Display => "your display (Wayland or X11), for GUI test runs",
            Group::Kvm => "hardware virtualisation (KVM)",
        }
    }

    /// What it shows of this machine: the identifiers commands can then
    /// read.
    pub fn shows(self) -> &'static str {
        match self {
            Group::Gpu => {
                "the GPU's model, UUID, serial number (where the driver gives it), PCI address, \
                 VBIOS and driver versions, and the connected monitors' EDID (maker, model, \
                 serial number)"
            }
            Group::Audio => {
                "your sound cards' names, and what PipeWire or PulseAudio lists (other apps' \
                 streams, device names)"
            }
            Group::Camera => "the cameras' names and serial numbers, and what they see",
            Group::Serial => "the adapters' names; whatever is attached can be talked to",
            Group::Usb => {
                "every USB device's vendor, product and serial number (keys, phones, \
                 hardware wallets)"
            }
            Group::Display => {
                "your screen's size and layout; under X11, every window's contents and your \
                 keystrokes"
            }
            Group::Kvm => "the CPU's virtualisation features",
        }
    }
}

/// One thing allowed: a group, or a device by its path.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Allow {
    /// A named group.
    Group(Group),
    /// A device (or a folder of them) under `/dev`.
    Path(PathBuf),
}

impl Allow {
    /// `gpu`, `audio`... or a path under `/dev` (`/dev/ttyUSB0`).
    pub fn parse(s: &str) -> Result<Allow, String> {
        let s = s.trim();
        if let Some(g) = Group::parse(s) {
            return Ok(Allow::Group(g));
        }
        let p = Path::new(s);
        let clean = p.is_absolute()
            && p.starts_with("/dev")
            && p != Path::new("/dev")
            && p.components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
        if clean && let Some(f) = NOT_DEVICES.iter().find(|f| p.starts_with(f)) {
            return Err(format!(
                "`{s}` isn't a device: {f} holds files other programs share (memory, \
                 terminals, queues), not hardware"
            ));
        }
        if clean {
            return Ok(Allow::Path(p.to_path_buf()));
        }
        Err(format!(
            "`{s}` isn't a device group or a device: use one of {}, or a path under /dev \
             (\"/dev/ttyUSB0\")",
            Group::ALL.map(Group::name).join(", ")
        ))
    }

    /// As written in settings.
    pub fn name(&self) -> String {
        match self {
            Allow::Group(g) => g.name().into(),
            Allow::Path(p) => p.display().to_string(),
        }
    }

    /// The group, if it is one.
    pub fn group(&self) -> Option<Group> {
        match self {
            Allow::Group(g) => Some(*g),
            Allow::Path(_) => None,
        }
    }
}

/// Places under `/dev` that hold other programs' files rather than
/// devices: never shown as one (the sandbox makes its own `/dev/shm`).
pub const NOT_DEVICES: &[&str] = &[
    "/dev/shm",
    "/dev/mqueue",
    "/dev/hugepages",
    "/dev/pts",
    "/dev/fd",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/stderr",
];

/// Whether `node` (a path under `/dev`, looked up under `root`: `/` or
/// where the real root is while the sandbox is built) may be shown as a
/// device: no folder on the way is a link (a link in `/dev/shm`, which
/// anyone can write, could lead to any folder), and it's a device, a
/// folder, or a link itself (which is copied, not followed).
#[cfg(unix)]
pub fn node_ok(root: &Path, node: &Path) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;
    let rel = node.strip_prefix("/").unwrap_or(node);
    let mut at = root.to_path_buf();
    let parts: Vec<_> = rel.components().collect();
    for (i, c) in parts.iter().enumerate() {
        let Component::Normal(name) = c else {
            return Err(format!("{}: not a plain path", node.display()));
        };
        at.push(name);
        let m = std::fs::symlink_metadata(&at).map_err(|e| format!("{}: {e}", node.display()))?;
        let t = m.file_type();
        let last = i + 1 == parts.len();
        if !last && !t.is_dir() {
            return Err(format!(
                "{}: a folder on the way is a link or not a folder: not shown",
                node.display()
            ));
        }
        if last && !(t.is_char_device() || t.is_block_device() || t.is_dir() || t.is_symlink()) {
            return Err(format!("{}: not a device: not shown", node.display()));
        }
    }
    Ok(())
}

/// Parses a settings list (`[sandbox] allow`).
pub fn parse_all(list: &[String]) -> Result<Vec<Allow>, String> {
    let mut v = Vec::new();
    for s in list {
        let a = Allow::parse(s)?;
        if !v.contains(&a) {
            v.push(a);
        }
    }
    Ok(v)
}

/// `gpu, /dev/ttyUSB0`, or `none`.
pub fn names(list: &[Allow]) -> String {
    if list.is_empty() {
        "none".into()
    } else {
        list.iter().map(Allow::name).collect::<Vec<_>>().join(", ")
    }
}

/// Adds `more` to `list`, without repeats.
pub fn merge(list: &mut Vec<Allow>, more: &[Allow]) {
    for a in more {
        if !list.contains(a) {
            list.push(a.clone());
        }
    }
}

/// Where the X11 cookie is shown in the full sandbox (not under your
/// home, whose path names you).
pub const XAUTHORITY_SHOWN: &str = "/run/cloak/Xauthority";

/// What a list of allowed devices means on Linux, worked out (outside
/// the sandbox) from what exists: the helper binds exactly this.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Device nodes and folders of them under `/dev`, bound as they are.
    pub nodes: Vec<PathBuf>,
    /// Files and folders shown read-only: (where they are, where shown).
    pub readonly: Vec<(PathBuf, PathBuf)>,
    /// Links made in the sandbox's `/sys`: (link, target).
    pub links: Vec<(PathBuf, PathBuf)>,
    /// Unix sockets made outside that commands may connect to (bound at
    /// their own paths).
    pub sockets: Vec<PathBuf>,
    /// Variables commands get (`WAYLAND_DISPLAY`, `DISPLAY`...).
    pub env: Vec<(String, String)>,
    /// `/sys` is shown (only the parts in `readonly` and `links`).
    pub sys: bool,
    /// The GPU's own files are shown (`/proc/driver/nvidia`): otherwise
    /// they're hidden.
    pub gpu: bool,
}

impl Plan {
    /// Nothing allowed.
    pub fn is_empty(&self) -> bool {
        *self == Plan::default()
    }
}

/// What [`plan`] reads of the system: the real one, or one made up for
/// tests and the simulation.
pub trait Fs {
    /// The names in a folder (none if it isn't one).
    fn list(&self, dir: &Path) -> Vec<String>;
    /// Whether something is there (a link counts, even dangling).
    fn exists(&self, p: &Path) -> bool;
    /// A small text file.
    fn read(&self, p: &Path) -> Option<String>;
    /// Where a path really is (links resolved).
    fn canonical(&self, p: &Path) -> Option<PathBuf>;
}

/// This machine.
pub struct RealFs;

impl Fs for RealFs {
    fn list(&self, dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
    fn exists(&self, p: &Path) -> bool {
        std::fs::symlink_metadata(p).is_ok()
    }
    fn read(&self, p: &Path) -> Option<String> {
        std::fs::read_to_string(p).ok()
    }
    fn canonical(&self, p: &Path) -> Option<PathBuf> {
        std::fs::canonicalize(p).ok()
    }
}

/// Kernel modules of GPU drivers, shown read-only with `gpu` (NVIDIA's
/// libraries read their version there).
const GPU_MODULES: &[&str] = &[
    "nvidia",
    "nvidia_uvm",
    "nvidia_modeset",
    "nvidia_drm",
    "amdgpu",
    "i915",
    "xe",
];

/// The device nodes in `/dev` a group covers, by name.
fn node_names(g: Group, name: &str) -> bool {
    let num = |prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
    };
    match g {
        Group::Gpu => name.starts_with("nvidia") || name == "kfd" || name == "dri",
        Group::Audio => name == "snd",
        Group::Camera => num("video") || num("media"),
        Group::Serial => num("ttyUSB") || num("ttyACM"),
        Group::Kvm => name == "kvm",
        Group::Usb | Group::Display => false,
    }
}

/// What `allow` means here (Linux): the nodes, `/sys` parts, sockets and
/// variables, for what exists. `env` reads your variables
/// (`XDG_RUNTIME_DIR`, `WAYLAND_DISPLAY`, `DISPLAY`, `XAUTHORITY`, `HOME`);
/// `full`: the full sandbox (the X11 cookie is shown at
/// [`XAUTHORITY_SHOWN`]).
pub fn plan(
    allow: &[Allow],
    fs: &dyn Fs,
    env: &dyn Fn(&str) -> Option<String>,
    full: bool,
) -> Plan {
    let mut p = Plan::default();
    let dev = Path::new("/dev");
    let names = fs.list(dev);
    let add_node = |p: &mut Plan, n: PathBuf| {
        if fs.exists(&n) && !p.nodes.contains(&n) {
            p.nodes.push(n);
        }
    };
    let runtime = env("XDG_RUNTIME_DIR").filter(|r| r.starts_with('/'));
    for a in allow {
        let g = match a {
            Allow::Path(path) => {
                add_node(&mut p, path.clone());
                continue;
            }
            Allow::Group(g) => *g,
        };
        for n in names.iter().filter(|n| node_names(g, n)) {
            add_node(&mut p, dev.join(n));
        }
        match g {
            Group::Gpu => {
                p.gpu = true;
                gpu_sys(&mut p, fs);
            }
            Group::Usb => add_node(&mut p, PathBuf::from("/dev/bus/usb")),
            Group::Audio => {
                if let Some(r) = &runtime {
                    let r = Path::new(r);
                    for s in [r.join("pipewire-0"), r.join("pulse/native")] {
                        if fs.exists(&s) && !p.sockets.contains(&s) {
                            if s.ends_with("pulse/native") {
                                p.env
                                    .push(("PULSE_SERVER".into(), format!("unix:{}", s.display())));
                            }
                            p.sockets.push(s);
                        }
                    }
                    set(&mut p.env, "XDG_RUNTIME_DIR", &r.display().to_string());
                }
            }
            Group::Display => display(&mut p, fs, env, runtime.as_deref(), full),
            Group::Camera | Group::Serial | Group::Kvm => {}
        }
    }
    p
}

fn set(env: &mut Vec<(String, String)>, k: &str, v: &str) {
    if !env.iter().any(|(n, _)| n == k) {
        env.push((k.into(), v.into()));
    }
}

/// The GPUs' folders in `/sys` (PCI display controllers and processing
/// accelerators), their drivers' modules, and the links that lead there.
fn gpu_sys(p: &mut Plan, fs: &dyn Fs) {
    let pci = Path::new("/sys/bus/pci/devices");
    let mut dirs: Vec<PathBuf> = Vec::new();
    for addr in fs.list(pci) {
        let link = pci.join(&addr);
        let class = fs.read(&link.join("class")).unwrap_or_default();
        let class = class.trim();
        if !(class.starts_with("0x03") || class.starts_with("0x12")) {
            continue;
        }
        let Some(real) = fs.canonical(&link) else {
            continue;
        };
        p.links.push((link, real.clone()));
        dirs.push(real);
    }
    for d in &dirs {
        p.readonly.push((d.clone(), d.clone()));
    }
    for m in GPU_MODULES {
        let d = Path::new("/sys/module").join(m);
        if fs.exists(&d) {
            p.readonly.push((d.clone(), d));
        }
    }
    // AMD's compute topology.
    for d in ["/sys/class/kfd", "/sys/devices/virtual/kfd"] {
        let d = PathBuf::from(d);
        if fs.exists(&d) {
            p.readonly.push((d.clone(), d));
        }
    }
    // The links into the GPUs' folders that libraries look them up by.
    for folder in ["/sys/class/drm", "/sys/dev/char"] {
        let folder = Path::new(folder);
        for name in fs.list(folder) {
            let link = folder.join(&name);
            if let Some(real) = fs.canonical(&link)
                && dirs.iter().any(|d| real.starts_with(d))
            {
                p.links.push((link, real));
            }
        }
    }
    p.sys = !p.readonly.is_empty() || !p.links.is_empty();
}

/// The display's socket (Wayland, else X11) and its variables.
fn display(
    p: &mut Plan,
    fs: &dyn Fs,
    env: &dyn Fn(&str) -> Option<String>,
    runtime: Option<&str>,
    full: bool,
) {
    if let Some(w) = env("WAYLAND_DISPLAY").filter(|w| !w.is_empty()) {
        let sock = if w.starts_with('/') {
            Some(PathBuf::from(&w))
        } else {
            runtime.map(|r| Path::new(r).join(&w))
        };
        if let Some(s) = sock.filter(|s| fs.exists(s)) {
            p.sockets.push(s);
            set(&mut p.env, "WAYLAND_DISPLAY", &w);
            if let Some(r) = runtime {
                set(&mut p.env, "XDG_RUNTIME_DIR", r);
            }
        }
    }
    if let Some(d) = env("DISPLAY") {
        // `:1` or `:1.0`: the local socket; a remote display isn't one.
        let n = d
            .strip_prefix(':')
            .map(|r| r.split('.').next().unwrap_or(""))
            .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()));
        if let Some(n) = n {
            let s = PathBuf::from(format!("/tmp/.X11-unix/X{n}"));
            if fs.exists(&s) {
                p.sockets.push(s);
                set(&mut p.env, "DISPLAY", &d);
                let cookie = env("XAUTHORITY")
                    .map(PathBuf::from)
                    .or_else(|| env("HOME").map(|h| Path::new(&h).join(".Xauthority")))
                    .filter(|c| fs.exists(c));
                if let Some(c) = cookie {
                    let shown = if full {
                        PathBuf::from(XAUTHORITY_SHOWN)
                    } else {
                        c.clone()
                    };
                    set(&mut p.env, "XAUTHORITY", &shown.display().to_string());
                    p.readonly.push((c, shown));
                }
            }
        }
    }
}

/// A project's request for devices (`[sandbox] allow` in its
/// `.cloak/code.toml`): a project can't grant itself devices. It's used
/// only once you approve this very list (`/sandbox allow project`); a
/// changed list asks again.
pub struct ProjectAsk {
    /// The project's settings file.
    pub file: PathBuf,
    /// What it asks for.
    pub list: Vec<Allow>,
}

impl ProjectAsk {
    /// The request in `root`'s `.cloak/code.toml` (`list`, from
    /// [`crate::config::SandboxConfig::project_allow`]), if any.
    pub fn new(root: &Path, list: &[String]) -> Result<Option<ProjectAsk>, String> {
        if list.is_empty() {
            return Ok(None);
        }
        Ok(Some(ProjectAsk {
            file: root.join(".cloak/code.toml"),
            list: parse_all(list)?,
        }))
    }

    /// What's approved: the file and its list, sorted.
    fn text(&self) -> String {
        let mut v: Vec<String> = self.list.iter().map(Allow::name).collect();
        v.sort();
        format!("devices: {}", v.join(","))
    }

    /// Whether you approved this list for this project.
    pub fn approved(&self, trust: &crate::slash::Trust) -> bool {
        trust.trusted(&self.file, &self.text())
    }

    /// Approves it (remembered in the vault; in memory only for an
    /// ephemeral session's read-only list).
    pub fn approve(&self, trust: &crate::slash::Trust) -> Result<(), String> {
        trust.trust(&self.file, &self.text())
    }

    /// What to say at the start when it isn't approved.
    pub fn notice(&self) -> String {
        format!(
            "This project's .cloak/code.toml asks to let commands use {} ({}). Not allowed: a \
             project can't grant devices itself. `/sandbox allow project` allows them (and \
             remembers it until the list changes); `/sandbox` says what each shows.",
            names(&self.list),
            self.list
                .iter()
                .map(|a| match a {
                    Allow::Group(g) => g.about().to_string(),
                    Allow::Path(p) => p.display().to_string(),
                })
                .collect::<Vec<_>>()
                .join("; ")
        )
    }
}

/// The devices a session starts with: yours (`[sandbox] allow`), and
/// the project's request once you approved it (never in safe mode), with
/// what to say about the project's.
pub fn session(
    settings: &crate::config::SandboxConfig,
    root: &Path,
    trust: &crate::slash::Trust,
    safe_mode: bool,
) -> Result<(Vec<Allow>, Vec<String>), String> {
    let mut list = parse_all(&settings.allow).map_err(|e| format!("[sandbox] allow: {e}"))?;
    let mut notes = Vec::new();
    if safe_mode {
        return Ok((list, notes));
    }
    if let Some(ask) = ProjectAsk::new(root, &settings.project_allow)? {
        if ask.approved(trust) {
            merge(&mut list, &ask.list);
            notes.push(format!(
                "Commands may use {} (this project's .cloak/code.toml; you approved it).",
                names(&ask.list)
            ));
        } else {
            notes.push(ask.notice());
        }
    }
    Ok((list, notes))
}

/// The vault list of approved project device requests, in cloak-code's
/// settings folder (`settings/code`).
pub fn project_trust(code_dir: Option<&Path>, ephemeral: bool) -> crate::slash::Trust {
    let t = crate::slash::Trust::named(code_dir, "trusted-devices");
    if ephemeral { t.read_only() } else { t }
}

/// The hint for a command's output that looks like a device the sandbox
/// hides, when that group isn't allowed: what to type.
///
/// ```
/// use cloak_code::sandbox::devices::{hint, Allow, Group};
///
/// let out = "RuntimeError: CUDA error: no CUDA-capable device is detected";
/// assert!(hint(out, &[]).unwrap().contains("/sandbox allow gpu"));
/// assert!(hint(out, &[Allow::Group(Group::Gpu)]).is_none());
/// assert!(hint("all tests passed", &[]).is_none());
/// ```
pub fn hint(output: &str, allowed: &[Allow]) -> Option<String> {
    let lower = output.to_ascii_lowercase();
    let g = missing(&lower)?;
    if allowed.contains(&Allow::Group(g)) {
        return None;
    }
    Some(format!(
        "[the sandbox hides {}: `/sandbox allow {}` lets commands use it for this session (or \
         `allow = [\"{}\"]` under [sandbox] in code.toml); a single command can ask for it \
         with \"devices\": [\"{}\"]]",
        match g {
            Group::Gpu => "the GPU",
            Group::Audio => "the sound devices",
            Group::Camera => "the cameras",
            Group::Serial => "serial devices",
            Group::Usb => "USB devices",
            Group::Display => "your display",
            Group::Kvm => "/dev/kvm",
        },
        g.name(),
        g.name(),
        g.name()
    ))
}

/// The group a failure's text points at, if it looks like a missing
/// device.
fn missing(lower: &str) -> Option<Group> {
    const GPU: &[&str] = &[
        "no cuda-capable device",
        "cuda driver version is insufficient",
        "cudaerrornodevice",
        "cuda_error_no_device",
        "failed to initialize nvml",
        "nvidia-smi has failed",
        "/dev/nvidia",
        "/dev/dri",
        "/dev/kfd",
        "no rocm-capable device",
        "hiperrornodevice",
        "vk_error_initialization_failed",
        "vk_error_incompatible_driver",
        "cannot find a compatible vulkan",
        "no opencl platforms",
        "clgetplatformids",
        "torch.cuda.is_available() is false",
    ];
    const DISPLAY: &[&str] = &[
        "cannot open display",
        "can't open display",
        "failed to connect to wayland",
        "wayland_display",
        "no display name and no $display",
        "could not connect to display",
    ];
    if GPU.iter().any(|s| lower.contains(s)) {
        return Some(Group::Gpu);
    }
    if DISPLAY.iter().any(|s| lower.contains(s)) {
        return Some(Group::Display);
    }
    // A /dev path that isn't there or can't be used.
    let dev_failure = [
        "no such file or directory",
        "no such device",
        "enodev",
        "enoent",
        "permission denied",
        "operation not permitted",
    ]
    .iter()
    .any(|s| lower.contains(s));
    if !dev_failure {
        return None;
    }
    for (needle, g) in [
        ("/dev/snd", Group::Audio),
        ("/dev/video", Group::Camera),
        ("/dev/media", Group::Camera),
        ("/dev/ttyusb", Group::Serial),
        ("/dev/ttyacm", Group::Serial),
        ("/dev/bus/usb", Group::Usb),
        ("/dev/kvm", Group::Kvm),
    ] {
        if lower.contains(needle) {
            return Some(g);
        }
    }
    if lower.contains("pipewire") || lower.contains("pulseaudio") || lower.contains("alsa lib") {
        return Some(Group::Audio);
    }
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// The GPU's `/sys` folder holds the monitors' EDID (`drm/card*-*/edid`):
    /// the question says so.
    #[test]
    fn the_gpu_question_names_monitors() {
        assert!(Group::Gpu.shows().contains("monitors' EDID"));
    }

    /// Only devices are shown as devices: not shared memory or terminals,
    /// not a plain file, and nothing reached through a link on the way
    /// (one in `/dev/shm` leading into a home folder).
    #[cfg(unix)]
    #[test]
    fn only_devices_are_shown() {
        for s in [
            "/dev/shm",
            "/dev/shm/x/id_ed25519",
            "/dev/pts/0",
            "/dev/fd/3",
        ] {
            assert!(Allow::parse(s).is_err(), "{s}");
        }
        assert!(Allow::parse("/dev/ttyUSB0").is_ok());
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let home = root.join("home/u/.ssh");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("id_ed25519"), "secret").unwrap();
        std::fs::create_dir_all(root.join("dev/serial")).unwrap();
        std::os::unix::fs::symlink("../../home/u/.ssh", root.join("dev/serial/by-id")).unwrap();
        std::os::unix::fs::symlink("../ttyUSB0", root.join("dev/serial/usb0")).unwrap();
        std::fs::write(root.join("dev/notes"), "x").unwrap();
        // Through a link: refused, though the path is under /dev.
        let e = node_ok(root, Path::new("/dev/serial/by-id/id_ed25519")).unwrap_err();
        assert!(e.contains("link"), "{e}");
        assert!(node_ok(root, Path::new("/dev/notes")).is_err());
        // A folder of them, a link itself (copied), and a real device.
        assert!(node_ok(root, Path::new("/dev/serial")).is_ok());
        assert!(node_ok(root, Path::new("/dev/serial/usb0")).is_ok());
        assert!(node_ok(Path::new("/"), Path::new("/dev/null")).is_ok());
    }

    /// A made-up system: paths, with text or a link target.
    #[derive(Default)]
    struct Fake {
        files: BTreeMap<PathBuf, Option<String>>,
        links: BTreeMap<PathBuf, PathBuf>,
    }

    impl Fake {
        fn file(mut self, p: &str, text: &str) -> Fake {
            self.files.insert(p.into(), Some(text.into()));
            self
        }
        fn link(mut self, p: &str, to: &str) -> Fake {
            self.links.insert(p.into(), to.into());
            self
        }
    }

    impl Fs for Fake {
        fn list(&self, dir: &Path) -> Vec<String> {
            let mut v: Vec<String> = self
                .files
                .keys()
                .chain(self.links.keys())
                .filter_map(|p| p.strip_prefix(dir).ok())
                .filter_map(|r| r.components().next())
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v.dedup();
            v
        }
        fn exists(&self, p: &Path) -> bool {
            self.links.contains_key(p) || self.files.keys().any(|f| f.starts_with(p))
        }
        fn read(&self, p: &Path) -> Option<String> {
            if let Some(t) = self.files.get(p) {
                return t.clone();
            }
            // Through a link.
            for (l, to) in &self.links {
                if let Ok(rest) = p.strip_prefix(l) {
                    return self.files.get(&to.join(rest)).cloned().flatten();
                }
            }
            None
        }
        fn canonical(&self, p: &Path) -> Option<PathBuf> {
            self.links
                .get(p)
                .cloned()
                .or_else(|| self.exists(p).then(|| p.into()))
        }
    }

    fn machine() -> Fake {
        let gpu = "/sys/devices/pci0000:00/0000:00:03.1/0000:0a:00.0";
        let nic = "/sys/devices/pci0000:00/0000:00:02.1/0000:05:00.0";
        Fake::default()
            .file("/dev/null", "")
            .file("/dev/nvidia0", "")
            .file("/dev/nvidiactl", "")
            .file("/dev/nvidia-uvm", "")
            .file("/dev/nvidia-caps/nvidia-cap1", "")
            .file("/dev/dri/card0", "")
            .file("/dev/snd/pcmC0D0p", "")
            .file("/dev/video0", "")
            .file("/dev/videofoo", "")
            .file("/dev/ttyUSB0", "")
            .file("/dev/ttyS0", "")
            .file("/dev/sda", "")
            .file(&format!("{gpu}/class"), "0x030000\n")
            .file(&format!("{nic}/class"), "0x020000\n")
            .file(&format!("{nic}/net/eth0/address"), "aa:bb:cc:dd:ee:ff\n")
            .link("/sys/bus/pci/devices/0000:0a:00.0", gpu)
            .link("/sys/bus/pci/devices/0000:05:00.0", nic)
            .link("/sys/class/drm/card0", &format!("{gpu}/drm/card0"))
            .link("/sys/dev/char/226:0", &format!("{gpu}/drm/card0"))
            .link("/sys/dev/char/4:64", "/sys/devices/virtual/tty/ttyS0")
            .file("/sys/module/nvidia/version", "620.85\n")
            .file("/sys/module/e1000e/version", "1\n")
            .file("/run/user/1000/pipewire-0", "")
            .file("/run/user/1000/wayland-1", "")
            .file("/tmp/.X11-unix/X1", "")
            .file("/home/ann/.Xauthority", "")
    }

    fn env(k: &str) -> Option<String> {
        match k {
            "XDG_RUNTIME_DIR" => Some("/run/user/1000".into()),
            "WAYLAND_DISPLAY" => Some("wayland-1".into()),
            "DISPLAY" => Some(":1".into()),
            "HOME" => Some("/home/ann".into()),
            _ => None,
        }
    }

    #[test]
    fn nothing_allowed_nothing_planned() {
        assert!(plan(&[], &machine(), &env, true).is_empty());
    }

    #[test]
    fn gpu_binds_its_nodes_and_only_its_sys() {
        let p = plan(&[Allow::Group(Group::Gpu)], &machine(), &env, true);
        let nodes: Vec<String> = p.nodes.iter().map(|n| n.display().to_string()).collect();
        assert_eq!(
            nodes,
            [
                "/dev/dri",
                "/dev/nvidia-caps",
                "/dev/nvidia-uvm",
                "/dev/nvidia0",
                "/dev/nvidiactl"
            ]
        );
        assert!(p.sys && p.gpu);
        let shown: Vec<String> = p
            .readonly
            .iter()
            .chain(&p.links)
            .map(|(a, b)| format!("{} {}", a.display(), b.display()))
            .collect();
        let all = shown.join("\n");
        assert!(all.contains("0000:0a:00.0"), "{all}");
        assert!(all.contains("/sys/module/nvidia"), "{all}");
        assert!(all.contains("/sys/class/drm/card0"), "{all}");
        assert!(all.contains("/sys/dev/char/226:0"), "{all}");
        // Not the network card, its MAC, other modules or other devices.
        for no in ["0000:05:00.0", "e1000e", "4:64", "net"] {
            assert!(!all.contains(no), "{no} in {all}");
        }
        assert!(p.sockets.is_empty() && p.env.is_empty());
    }

    #[test]
    fn groups_take_only_what_exists() {
        let m = machine();
        let p = plan(
            &[
                Allow::Group(Group::Camera),
                Allow::Group(Group::Serial),
                Allow::Group(Group::Kvm),
                Allow::Group(Group::Usb),
            ],
            &m,
            &env,
            true,
        );
        let nodes: Vec<String> = p.nodes.iter().map(|n| n.display().to_string()).collect();
        assert_eq!(nodes, ["/dev/video0", "/dev/ttyUSB0"]);
        assert!(!p.sys);
        let p = plan(&[Allow::Path("/dev/sda".into())], &m, &env, true);
        assert_eq!(p.nodes, [PathBuf::from("/dev/sda")]);
        assert!(plan(&[Allow::Path("/dev/nope".into())], &m, &env, true).is_empty());
    }

    #[test]
    fn audio_and_display_bring_their_sockets() {
        let p = plan(&[Allow::Group(Group::Audio)], &machine(), &env, true);
        assert_eq!(p.nodes, [PathBuf::from("/dev/snd")]);
        assert_eq!(p.sockets, [PathBuf::from("/run/user/1000/pipewire-0")]);
        let p = plan(&[Allow::Group(Group::Display)], &machine(), &env, true);
        assert_eq!(
            p.sockets,
            [
                PathBuf::from("/run/user/1000/wayland-1"),
                PathBuf::from("/tmp/.X11-unix/X1")
            ]
        );
        let get = |k: &str| p.env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("WAYLAND_DISPLAY"), Some("wayland-1"));
        assert_eq!(get("DISPLAY"), Some(":1"));
        // The cookie, not at a path that names you.
        assert_eq!(get("XAUTHORITY"), Some(XAUTHORITY_SHOWN));
        assert_eq!(
            p.readonly,
            [(
                PathBuf::from("/home/ann/.Xauthority"),
                PathBuf::from(XAUTHORITY_SHOWN)
            )]
        );
        let p = plan(&[Allow::Group(Group::Display)], &machine(), &env, false);
        assert_eq!(p.readonly[0].1, PathBuf::from("/home/ann/.Xauthority"));
    }

    #[test]
    fn parsing() {
        assert_eq!(
            parse_all(&["GPU".into(), "gpu".into(), "/dev/ttyUSB0".into()]).unwrap(),
            [Allow::Group(Group::Gpu), Allow::Path("/dev/ttyUSB0".into())]
        );
        for bad in [
            "/dev",
            "/dev/../etc/shadow",
            "dev/kvm",
            "/sys/class",
            "all",
            "",
        ] {
            assert!(Allow::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(names(&[]), "none");
    }

    #[test]
    fn hints() {
        for (out, g) in [
            (
                "Failed to initialize NVML: Generic operating system error",
                "gpu",
            ),
            ("open(/dev/nvidia0): No such file or directory", "gpu"),
            ("CUDA error: no CUDA-capable device is detected", "gpu"),
            (
                "ALSA lib pcm.c: cannot open /dev/snd/pcmC0D0p: No such file or directory",
                "audio",
            ),
            ("Error: Can't open display: :1", "display"),
            ("could not open /dev/ttyUSB0: ENODEV", "serial"),
            ("/dev/kvm: No such file or directory", "kvm"),
        ] {
            let h = hint(out, &[]).unwrap_or_else(|| panic!("{out}"));
            assert!(h.contains(&format!("/sandbox allow {g}")), "{h}");
        }
        assert!(hint("error[E0308]: mismatched types", &[]).is_none());
        assert!(hint("cat: /dev/stdin: No such file or directory", &[]).is_none());
    }
}
