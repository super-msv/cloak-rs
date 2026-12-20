//! macOS: `sandbox-exec` with a generated profile (SBPL), deny by
//! default. Allowed: reading files (but the home folder's secrets),
//! running programs, writing to the project, the writable folders and the
//! temporary folders (but the protected files: `.git/hooks`...), the
//! network only to the proxy's port on loopback, signals only within the
//! sandbox, and the few system services ordinary command-line programs
//! need (user and group lookups, certificate checks, preferences, logging).
//! Not allowed: other sockets (`docker.sock`, SSH and GPG agents), DNS
//! lookups of its own (the proxy resolves), Apple events (driving other
//! apps), the pasteboard, the keychain, the window server.
//!
//! Devices (`[sandbox] allow`, see [`super::devices`]): `gpu` opens Metal
//! (the GPU's IOKit user clients, its shader compiler service, reading
//! IOKit properties, which also shows the Mac's serial number), `audio`
//! Core Audio's services, `serial` `/dev/cu.*` and `/dev/tty.*`, `usb`
//! the USB user clients, a `/dev` path that device. `camera`, `display`
//! and `kvm` add nothing: the camera is granted per app by the system,
//! the window server stays closed, and there's no KVM.
//!
//! It can't be run here (it's macOS-only): the tests check its text.
//! TODO(polish): a private home, as on Linux.

use std::path::Path;

use super::{Net, Policy};

/// Quotes a path for SBPL.
fn quote(p: &Path) -> String {
    let s = p.to_string_lossy();
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The same path under `/private` too: `/tmp`, `/var` and `/etc` are links
/// there, and the sandbox sees resolved paths.
fn both(p: &Path) -> Vec<String> {
    let mut v = vec![quote(p)];
    for l in ["/tmp", "/var", "/etc"] {
        if p.starts_with(l) {
            v.push(quote(
                &Path::new("/private").join(p.strip_prefix("/").unwrap_or(p)),
            ));
        }
    }
    v
}

/// The system services allowed (Mach lookups). Everything else is
/// refused, the sensitive ones above all: `com.apple.coreservices.appleevents`
/// (driving other apps), `com.apple.coreservices.launchservicesd` (`open`
/// starts apps outside the sandbox), `com.apple.pasteboard.1`,
/// `com.apple.SecurityServer` (the keychain), `com.apple.windowserver.active`,
/// `com.apple.tccd`, `com.apple.dnssd.service` (DNS of its own).
const MACH_SERVICES: &[&str] = &[
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.opendirectoryd.membership",
    "com.apple.system.notification_center",
    "com.apple.system.logger",
    "com.apple.logd",
    "com.apple.diagnosticd",
    "com.apple.trustd",
    "com.apple.trustd.agent",
    "com.apple.ocspd",
    "com.apple.cfprefsd.daemon",
    "com.apple.cfprefsd.agent",
    "com.apple.bsd.dirhelper",
];

/// The profile for a policy.
pub fn profile(p: &Policy) -> String {
    let mut s = String::from(
        "(version 1)\n\
         (deny default)\n\
         ; Programs: run, fork, look at themselves and their own children.\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow signal (target same-sandbox))\n\
         (allow process-info* (target same-sandbox))\n\
         (allow sysctl-read)\n\
         (allow user-preference-read)\n\
         (allow iokit-open (iokit-user-client-class \"RootDomainUserClient\"))\n\
         (allow ipc-posix-sem)\n\
         (allow ipc-posix-shm-read-data ipc-posix-shm-write-data ipc-posix-shm-write-create\n\
         \x20   (ipc-posix-name-regex #\"^/?apple\\.shm\\.notification_center\"))\n\
         (allow mach-lookup (global-name",
    );
    for m in MACH_SERVICES {
        s.push_str(&format!(" \"{m}\""));
    }
    s.push_str("))\n");
    s.push_str(
        "; Files: everything may be read; writes only below.\n\
         (allow file-read*)\n\
         (allow file-write-data file-ioctl (literal \"/dev/null\") (literal \"/dev/zero\")\n\
         \x20   (literal \"/dev/dtracehelper\"))\n\
         (allow file-write*\n\
         \x20   (subpath \"/private/tmp\") (subpath \"/private/var/folders\")",
    );
    for w in std::iter::once(&p.workspace)
        .chain(&p.writable)
        .chain(&p.shared_git)
    {
        for q in both(w) {
            s.push_str(&format!(" (subpath {q})"));
        }
    }
    s.push_str(")\n");
    // Later rules win: what's protected, then what's hidden.
    let explicit = |x: &Path| p.writable.iter().any(|w| x.starts_with(w));
    let protected: Vec<_> = p.protected.iter().filter(|x| !explicit(x)).collect();
    if !protected.is_empty() {
        s.push_str("; Read-only: runs or loads outside the sandbox later.\n(deny file-write*");
        for x in protected {
            for q in both(x) {
                s.push_str(&format!(" (subpath {q})"));
            }
        }
        // The project's .git itself can't be moved aside and replaced.
        let git = p.workspace.join(".git");
        if !explicit(&git) {
            for q in both(&git) {
                s.push_str(&format!(" (literal {q})"));
            }
        }
        s.push_str(")\n");
    }
    for h in &p.hidden {
        for q in both(h) {
            s.push_str(&format!("(deny file-read* file-write* (subpath {q}))\n"));
        }
    }
    s.push_str("; Network: only to the proxy (no DNS of its own: the proxy resolves).\n");
    match &p.net {
        Net::Proxy { port, .. } => s.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
        )),
        Net::None => {}
    }
    // Unix sockets made outside that it may use (the claude CLI's tools).
    for sock in &p.sockets {
        for q in both(sock) {
            s.push_str(&format!(
                "(allow network-outbound (remote unix-socket (subpath {q})))\n"
            ));
        }
    }
    devices(p, &mut s);
    s.push_str(
        "(deny process-exec (literal \"/usr/bin/sudo\") (literal \"/usr/bin/osascript\"))\n",
    );
    s
}

/// The rules for the allowed devices.
fn devices(p: &Policy, s: &mut String) {
    use super::devices::{Allow, Group};
    for a in &p.devices {
        match a {
            Allow::Group(Group::Gpu) => s.push_str(
                "; Devices: the GPU (Metal).\n\
                 (allow iokit-get-properties)\n\
                 (allow iokit-open (iokit-user-client-class \"AGXDeviceUserClient\" \
                 \"AGXSharedUserClient\" \"IOSurfaceRootUserClient\" \"IOAccelDevice2\" \
                 \"IOAccelSharedUserClient2\" \"IOAccelContext2\" \"AppleGPUWranglerClient\" \
                 \"AppleMGPUPowerControlClient\"))\n\
                 (allow mach-lookup (global-name \"com.apple.MTLCompilerService\" \
                 \"com.apple.gpumemd.source\"))\n",
            ),
            Allow::Group(Group::Audio) => s.push_str(
                "; Devices: sound (Core Audio).\n\
                 (allow mach-lookup (global-name \"com.apple.audio.coreaudiod\" \
                 \"com.apple.audio.audiohald\" \"com.apple.audio.AudioComponentRegistrar\"))\n\
                 (allow ipc-posix-shm-read-data ipc-posix-shm-write-data)\n",
            ),
            Allow::Group(Group::Serial) => s.push_str(
                "; Devices: serial adapters.\n\
                 (allow file-write-data file-ioctl (regex #\"^/dev/cu\\.\" #\"^/dev/tty\\.\"))\n",
            ),
            Allow::Group(Group::Usb) => s.push_str(
                "; Devices: USB.\n\
                 (allow iokit-open (iokit-user-client-class \"IOUSBDeviceUserClientV2\" \
                 \"IOUSBInterfaceUserClientV2\" \"AppleUSBHostDeviceUserClient\" \
                 \"AppleUSBHostInterfaceUserClient\"))\n",
            ),
            Allow::Path(d) => s.push_str(&format!(
                "(allow file-write-data file-ioctl (literal {}))\n",
                quote(d)
            )),
            // The camera, the window server and KVM: not available.
            Allow::Group(Group::Camera | Group::Display | Group::Kvm) => {}
        }
    }
}

/// The command that runs `argv` under the profile.
#[cfg(target_os = "macos")]
pub fn command(
    p: &Policy,
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-p")
        .arg(profile(p))
        .args(argv)
        .current_dir(cwd)
        .env_clear()
        .envs(p.env(env));
    cmd
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn policy() -> Policy {
        let mut p = Policy::new(
            Path::new("/Users/me/my \"proj\""),
            vec![PathBuf::from("/Users/me/.cargo/registry")],
            Net::Proxy {
                port: 4242,
                socket: None,
                auth: "u:p".into(),
            },
        );
        p.hidden = vec![PathBuf::from("/Users/me/.ssh")];
        p.protected = vec![
            PathBuf::from("/Users/me/my \"proj\"/.git/hooks"),
            PathBuf::from("/Users/me/my \"proj\"/.cloak"),
        ];
        p
    }

    #[test]
    fn devices_only_when_allowed() {
        use crate::sandbox::devices::{Allow, Group};
        let mut p = policy();
        let none = profile(&p);
        assert!(!none.contains("AGXDeviceUserClient") && !none.contains("iokit-get-properties"));
        assert!(!none.contains("coreaudiod") && !none.contains("/dev/cu"));
        p.devices = vec![
            Allow::Group(Group::Gpu),
            Allow::Group(Group::Serial),
            Allow::Path("/dev/cu.usbmodem1".into()),
        ];
        let s = profile(&p);
        assert!(s.contains("AGXDeviceUserClient") && s.contains("MTLCompilerService"));
        assert!(s.contains("(regex #\"^/dev/cu\\.\""), "{s}");
        assert!(s.contains("(literal \"/dev/cu.usbmodem1\")"));
        assert!(!s.contains("coreaudiod"));
        // Still no network but the proxy.
        assert_eq!(s.matches("network-outbound").count(), 1, "{s}");
    }

    #[test]
    fn profile_text() {
        let mut p = policy();
        let s = profile(&p);
        assert!(s.starts_with("(version 1)\n(deny default)\n"), "{s}");
        assert!(!s.contains("(allow default)"));
        assert!(s.contains("(subpath \"/Users/me/my \\\"proj\\\"\")"), "{s}");
        assert!(s.contains("(subpath \"/Users/me/.cargo/registry\")"));
        assert!(s.contains("(allow network-outbound (remote ip \"localhost:4242\"))"));
        // No other network: no blanket network allow, no DNS socket.
        assert!(!s.contains("(allow network*"));
        assert!(!s.contains("(allow network-outbound)"));
        assert!(!s.contains("mDNSResponder"));
        assert_eq!(s.matches("network-outbound").count(), 1, "{s}");
        p.net = Net::None;
        assert!(!profile(&p).contains("localhost:"));
    }

    #[test]
    fn writes_only_where_allowed() {
        let s = profile(&policy());
        // The only file-write allows: devices, temporary folders, the
        // project, the writable folders.
        let allows: Vec<&str> = s
            .lines()
            .filter(|l| l.starts_with("(allow file-write"))
            .collect();
        assert_eq!(allows.len(), 2, "{allows:?}");
        assert!(allows[0].contains("/dev/null"));
        let w = s
            .split("(allow file-write*\n")
            .nth(1)
            .unwrap()
            .lines()
            .next()
            .unwrap();
        for part in w.split(") (") {
            assert!(
                [
                    "/private/tmp",
                    "/private/var/folders",
                    "/Users/me/my",
                    "/Users/me/.cargo/registry"
                ]
                .iter()
                .any(|ok| part.contains(ok)),
                "{part}"
            );
        }
        // Protected files and secrets come after, so they win.
        let at = |needle: &str| s.find(needle).unwrap();
        assert!(
            at("(deny file-write* (subpath \"/Users/me/my \\\"proj\\\"/.git/hooks\")")
                > at("(allow file-write*\n")
        );
        assert!(s.contains("(literal \"/Users/me/my \\\"proj\\\"/.git\")"));
        assert!(s.contains("(deny file-read* file-write* (subpath \"/Users/me/.ssh\"))"));
    }

    #[test]
    fn sensitive_services_refused() {
        let s = profile(&policy());
        for bad in [
            "appleevents",
            "launchservicesd",
            "dnssd",
            "pasteboard",
            "SecurityServer",
            "windowserver",
            "tccd",
        ] {
            assert!(!s.contains(bad), "{bad}");
        }
        assert!(s.contains("(allow signal (target same-sandbox))"));
        assert!(!s.contains("(allow signal)"));
        assert!(s.contains("/usr/bin/osascript"));
    }

    #[test]
    fn private_paths_too() {
        let mut p = policy();
        p.writable = vec![PathBuf::from("/tmp/build")];
        let s = profile(&p);
        assert!(s.contains("(subpath \"/tmp/build\") (subpath \"/private/tmp/build\")"));
    }

    #[test]
    fn explicitly_writable_isnt_protected() {
        let mut p = policy();
        p.writable
            .push(PathBuf::from("/Users/me/my \"proj\"/.git/hooks"));
        let s = profile(&p);
        assert!(
            !s.contains("(deny file-write* (subpath \"/Users/me/my \\\"proj\\\"/.git/hooks\")")
        );
        assert!(s.contains("/.cloak"));
    }
}
