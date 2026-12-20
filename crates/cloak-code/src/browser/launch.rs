//! Finding and starting a browser you already have: Chrome, Chromium,
//! Edge or Brave (they speak the DevTools protocol). Nothing is
//! downloaded and nothing is needed to build cloak code.
//!
//! It starts headless, with a throwaway profile, its proxy set to cloak
//! code's, names looked up only by the proxy (`--host-resolver-rules`
//! sends every lookup nowhere), QUIC and non-proxied UDP (WebRTC) off,
//! and the background traffic Chrome makes on its own (updates, safe
//! browsing, metrics, translation, prefetching) turned off. On Unix it's
//! driven over its debugging pipe, so no port is open for others to
//! drive it.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use super::{Launcher, Spec, Started};
use crate::external::{Proc, own_group};

/// Program names looked for on the `PATH`.
const NAMES: &[&str] = &[
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "chrome",
    "microsoft-edge",
    "microsoft-edge-stable",
    "brave-browser",
    "brave",
];

/// Where browsers live outside the `PATH`.
fn well_known() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(target_os = "macos") {
        for p in [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ] {
            v.push(PathBuf::from(p));
        }
    }
    if cfg!(windows) {
        for base in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(dir) = std::env::var_os(base) {
                let dir = PathBuf::from(dir);
                v.push(dir.join("Google/Chrome/Application/chrome.exe"));
                v.push(dir.join("Chromium/Application/chrome.exe"));
                v.push(dir.join("Microsoft/Edge/Application/msedge.exe"));
                v.push(dir.join("BraveSoftware/Brave-Browser/Application/brave.exe"));
            }
        }
    }
    v
}

/// What to say when there's no browser.
pub const NONE_FOUND: &str = "no Chrome, Chromium, Edge or Brave is installed here: install one, \
     or set its path with `[browser] path = \"...\"` in ~/.config/cloak/code.toml (or \
     CLOAK_CODE_BROWSER=/path/to/chrome)";

/// The browser to use: `configured` (or `CLOAK_CODE_BROWSER`), else the
/// first one found. Firefox is refused: it doesn't speak the DevTools
/// protocol any more.
pub fn find(configured: Option<&Path>) -> Result<PathBuf, String> {
    let chosen = configured.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("CLOAK_CODE_BROWSER")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    if let Some(path) = chosen {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if name.contains("firefox") || name.contains("librewolf") {
            return Err(format!(
                "{}: Firefox doesn't speak the DevTools protocol the browser tools use: point \
                 `[browser] path` at Chrome, Chromium, Edge or Brave",
                path.display()
            ));
        }
        return crate::external::which(&path.to_string_lossy())
            .filter(|p| p.is_file())
            .ok_or_else(|| format!("the browser {} wasn't found", path.display()));
    }
    for name in NAMES {
        if let Some(p) = crate::external::which(name) {
            return Ok(p);
        }
    }
    well_known()
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| NONE_FOUND.to_string())
}

/// The command line: headless, the profile, the proxy (the default
/// context's; each site's context sets its own too), no lookups of its
/// own, no UDP, nothing in the background. `own_sandbox`: cloak's sandbox
/// holds it, so Chrome's own (which needs namespaces cloak's sandbox
/// doesn't allow inside) is off. `pipe`: driven over fds 3 and 4.
pub fn args(profile: &Path, proxy_port: u16, own_sandbox: bool, pipe: bool) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "--headless=new".into(),
        format!("--user-data-dir={}", profile.display()),
        format!("--proxy-server=http://127.0.0.1:{proxy_port}"),
        // Even this machine goes through the proxy (it lets through only
        // the ports you named).
        "--proxy-bypass-list=<-loopback>".into(),
        // Every name is looked up by the proxy, at the far end: none here.
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into(),
        "--disable-quic".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--dns-prefetch-disable".into(),
        "--disable-background-networking".into(),
        "--disable-component-update".into(),
        "--disable-sync".into(),
        "--disable-domain-reliability".into(),
        "--disable-client-side-phishing-detection".into(),
        "--disable-breakpad".into(),
        "--disable-crash-reporter".into(),
        "--metrics-recording-only".into(),
        "--no-pings".into(),
        "--disable-default-apps".into(),
        "--disable-extensions".into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--password-store=basic".into(),
        "--use-mock-keychain".into(),
        "--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,\
         AutofillServerCommunication,CertificateTransparencyComponentUpdater,\
         InterestFeedContentSuggestions,NetworkPrediction,PrivacySandboxSettings4,\
         SafeBrowsingEnhancedProtection,AsyncDns,DnsOverHttps,PreconnectToSearch,\
         NavigationPredictor,Prerender2,SpeculationRulesPrefetchFuture,\
         LoadingPredictorUseOptimizationGuide,SearchPrefetchServicePrefetching,\
         NetErrorPageAlternateErrorPages,MediaEngagementBypassAutoplayPolicies"
            .into(),
        "--mute-audio".into(),
        "--hide-scrollbars".into(),
        "--disable-dev-shm-usage".into(),
        "--window-size=1280,800".into(),
    ];
    if own_sandbox {
        a.push("--no-sandbox".into());
        a.push("--no-zygote".into());
    }
    if pipe {
        a.push("--remote-debugging-pipe".into());
    } else {
        // Windows: a port on this machine (its websocket path is random,
        // in the profile). No page may open it: cloak-code's own client
        // sends no Origin, which Chrome lets through, and with no
        // `--remote-allow-origins` it refuses every connection that does.
        a.push("--remote-debugging-port=0".into());
    }
    a.push("about:blank".into());
    a
}

/// The profile's settings: no preconnecting or prefetching (Chrome
/// otherwise connects ahead to links and its search engine), no search
/// suggestions, error-page lookups, safe browsing, translation, password
/// saving or autofill.
pub const PREFERENCES: &str = r#"{
  "net": {"network_prediction_options": 2},
  "search": {"suggest_enabled": false},
  "alternate_error_pages": {"enabled": false},
  "safebrowsing": {"enabled": false, "enhanced": false},
  "translate": {"enabled": false},
  "credentials_enable_service": false,
  "profile": {"password_manager_enabled": false},
  "autofill": {"enabled": false, "profile_enabled": false, "credit_card_enabled": false},
  "download": {"prompt_for_download": false},
  "browser": {"has_seen_welcome_page": true}
}"#;

/// Writes [`PREFERENCES`] into a new profile.
pub fn prepare_profile(profile: &Path) -> Result<(), String> {
    let dir = profile.join("Default");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let file = dir.join("Preferences");
    crate::tools::nofollow::write(&file, PREFERENCES.as_bytes()).map_err(|e| {
        format!(
            "the browser's settings: {}",
            crate::tools::nofollow::explain(&file, &e)
        )
    })
}

/// The settings every page needs to stay private, for tests and the
/// simulation: each must be in [`args`].
pub const REQUIRED: &[&str] = &[
    "--headless=new",
    "--proxy-bypass-list=<-loopback>",
    "--host-resolver-rules=MAP * ~NOTFOUND",
    "--disable-quic",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--dns-prefetch-disable",
    "--disable-background-networking",
];

/// Starts real browsers.
pub struct Real;

#[async_trait::async_trait]
impl Launcher for Real {
    fn find(&self, configured: Option<&Path>) -> Result<PathBuf, String> {
        find(configured)
    }

    async fn launch(&self, spec: &Spec) -> Result<Started, String> {
        let mut argv = vec![spec.program.to_string_lossy().into_owned()];
        argv.extend(spec.args.iter().cloned());
        let mut cmd = spec.sandbox.command_argv(&argv, &spec.profile, &[])?;
        for var in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
        ] {
            cmd.env_remove(var);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        own_group(&mut cmd);
        spawn(cmd, spec).await
    }
}

#[cfg(unix)]
async fn spawn(mut cmd: tokio::process::Command, spec: &Spec) -> Result<Started, String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // Two pipes: the browser reads commands on fd 3 and writes on fd 4.
    let pipe = || -> Result<(OwnedFd, OwnedFd), String> {
        let mut fds = [0i32; 2];
        // SAFETY: pipe(2) into a two-element array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(format!("a pipe: {}", std::io::Error::last_os_error()));
        }
        // Above 9, close-on-exec: out of the way of 3 and 4, and not
        // passed to anything else this process starts.
        let high = |fd: i32| -> Result<OwnedFd, String> {
            // SAFETY: fcntl on a descriptor we own, then close the original.
            let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
            unsafe { libc::close(fd) };
            if n < 0 {
                return Err(format!("a pipe: {}", std::io::Error::last_os_error()));
            }
            // SAFETY: a new descriptor only we hold.
            Ok(unsafe { OwnedFd::from_raw_fd(n) })
        };
        Ok((high(fds[0])?, high(fds[1])?))
    };
    let (cmd_read, cmd_write) = pipe()?;
    let (out_read, out_write) = pipe()?;
    let (r, w) = (cmd_read.as_raw_fd(), out_write.as_raw_fd());
    // SAFETY: only dup2 between fork and exec (async-signal-safe).
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(r, 3) < 0 || libc::dup2(w, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = spec
        .sandbox
        .spawn(&mut cmd)
        .map_err(|e| format!("starting {}: {e}", spec.program.display()))?;
    // The browser's ends are its own now.
    drop(cmd_read);
    drop(out_write);
    let to = tokio::net::unix::pipe::Sender::from_owned_fd(cmd_write)
        .map_err(|e| format!("the browser's pipe: {e}"))?;
    let from = tokio::net::unix::pipe::Receiver::from_owned_fd(out_read)
        .map_err(|e| format!("the browser's pipe: {e}"))?;
    Ok(Started {
        wire: super::cdp::pipe_wire(to, from),
        proc: Some(Proc::new(child)),
    })
}

/// Without pipes: the websocket the browser opens on this machine, found
/// through the `DevToolsActivePort` file it writes into its profile.
#[cfg(windows)]
async fn spawn(mut cmd: tokio::process::Command, spec: &Spec) -> Result<Started, String> {
    use futures_util::{SinkExt, StreamExt};
    use tokio::sync::mpsc;
    use tokio_tungstenite::tungstenite::Message;

    let child = spec
        .sandbox
        .spawn(&mut cmd)
        .map_err(|e| format!("starting {}: {e}", spec.program.display()))?;
    let proc = Proc::new(child);
    let file = spec.profile.join("DevToolsActivePort");
    let mut found = None;
    for _ in 0..150 {
        if let Ok(text) = std::fs::read_to_string(&file) {
            let mut lines = text.lines();
            if let (Some(port), Some(path)) = (lines.next(), lines.next())
                && let Ok(port) = port.trim().parse::<u16>()
                && path.starts_with("/devtools/browser/")
            {
                found = Some(format!("ws://127.0.0.1:{port}{}", path.trim()));
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let url = found.ok_or("the browser didn't open its debugging port")?;
    let (ws, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .map_err(|e| format!("connecting to the browser: {e}"))?;
    let (mut sink, mut stream) = ws.split();
    let (tx, mut out) = mpsc::unbounded_channel::<String>();
    let (inc, rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        while let Some(m) = out.recv().await {
            if sink.send(Message::text(m)).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        while let Some(Ok(m)) = stream.next().await {
            if let Message::Text(t) = m
                && inc.send(t.to_string()).is_err()
            {
                break;
            }
        }
    });
    Ok(Started {
        wire: super::cdp::Wire { tx, rx },
        proc: Some(proc),
    })
}

#[cfg(not(any(unix, windows)))]
async fn spawn(_cmd: tokio::process::Command, _spec: &Spec) -> Result<Started, String> {
    Err("the browser tools aren't available on this system".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_flags() {
        let a = args(Path::new("/tmp/p"), 4242, true, true).join(" ");
        for needed in REQUIRED {
            assert!(a.contains(needed), "{needed}");
        }
        for needed in [
            "--proxy-server=http://127.0.0.1:4242",
            "--user-data-dir=/tmp/p",
            "--remote-debugging-pipe",
            "--no-sandbox",
        ] {
            assert!(a.contains(needed), "{needed}");
        }
        let a = args(Path::new("/tmp/p"), 4242, false, false).join(" ");
        assert!(!a.contains("--no-sandbox"));
        assert!(a.contains("--remote-debugging-port=0"));
        // No web page (a local one included) may drive it.
        assert!(!a.contains("--remote-allow-origins"));
    }

    #[test]
    fn firefox_and_missing_browsers() {
        let e = find(Some(Path::new("/usr/bin/firefox"))).unwrap_err();
        assert!(e.contains("DevTools"), "{e}");
        let e = find(Some(Path::new("/nonexistent/chrome"))).unwrap_err();
        assert!(e.contains("wasn't found"), "{e}");
    }
}
