//! Getting unstuck with no internet: `cloak help kill-switch`, the same
//! text in a file next to the settings, and (Windows) a script that lifts
//! the kill switch without cloak. Someone whose network is blocked can't
//! look anything up, so all of it works offline and is complete.

use std::path::PathBuf;

use crate::system::{NFT_TABLE, PF_ANCHOR, WFP_SUBLAYER};

/// The rescue text's file name, next to vpn.toml.
pub const HELP_FILE: &str = "KILL-SWITCH-HELP.txt";

/// The Windows unblock script's file name, next to vpn.toml.
pub const SCRIPT_FILE: &str = "cloak-vpn-unblock.ps1";

/// The boot-time block's name: its systemd unit (`.service`) and launchd
/// job (`.plist`).
pub const HOLD_LABEL: &str = "cloak-vpn-killswitch";

/// Where, in a WFP filter (FWPM_FILTER0, 64-bit), the script finds its
/// sublayer and its id; checked against the real layout on Windows.
pub const FILTER_SUBLAYER_OFFSET: usize = 80;
/// See [`FILTER_SUBLAYER_OFFSET`].
pub const FILTER_ID_OFFSET: usize = 176;

/// The systems the text is written for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    /// Linux.
    Linux,
    /// macOS.
    MacOs,
    /// Windows.
    Windows,
}

impl Os {
    /// The one this is built for.
    pub fn this() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::MacOs
        } else {
            Os::Linux
        }
    }

    /// A cloak command as it's run with the rights it needs.
    pub fn admin(self, args: &str) -> String {
        match self {
            Os::Windows => format!("cloak {args}"),
            _ => format!("sudo cloak {args}"),
        }
    }

    /// The folder vpn.toml (and the rescue files) are in.
    pub fn settings_dir(self) -> String {
        match self {
            Os::Windows => windows_settings_dir(),
            _ => "/etc/cloak".into(),
        }
    }

    fn sep(self) -> char {
        if self == Os::Windows { '\\' } else { '/' }
    }

    /// The rescue text's path.
    pub fn help_file(self) -> String {
        format!("{}{}{HELP_FILE}", self.settings_dir(), self.sep())
    }

    fn script_file(self) -> String {
        format!("{}{}{SCRIPT_FILE}", self.settings_dir(), self.sep())
    }

    fn log(self) -> String {
        match self {
            Os::Linux => {
                "sudo cat /run/cloak-vpn/log    (as a service: journalctl -u cloak-vpn)".into()
            }
            Os::MacOs => {
                "sudo cat /var/run/cloak-vpn/log    (as a service: /var/log/cloak-vpn.log)".into()
            }
            Os::Windows => format!("{}\\run\\log", self.settings_dir()),
        }
    }
}

fn windows_settings_dir() -> String {
    #[cfg(windows)]
    return crate::config::program_data().display().to_string();
    #[cfg(not(windows))]
    r"C:\ProgramData\cloak".into()
}

/// The WFP sublayer's key as Windows writes GUIDs.
pub fn sublayer_guid() -> String {
    let h = format!("{WFP_SUBLAYER:032x}");
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// The commands that lift the kill switch without cloak, one a line; a
/// note follows some, after four spaces and "(".
pub fn last_resort(os: Os) -> Vec<String> {
    match os {
        Os::Linux => vec![
            format!("sudo nft delete table inet {NFT_TABLE}"),
            "sudo umount /etc/resolv.conf    (\"not mounted\" is fine)".into(),
            format!("sudo systemctl disable --now cloak-vpn.service {HOLD_LABEL}.service"),
        ],
        Os::MacOs => vec![
            format!("sudo pfctl -a {PF_ANCHOR} -F all"),
            "sudo networksetup -setdnsservers Wi-Fi empty    (and so for each service \
             `networksetup -listallnetworkservices` lists)"
                .into(),
            format!("sudo launchctl bootout system /Library/LaunchDaemons/{HOLD_LABEL}.plist"),
            "sudo launchctl bootout system /Library/LaunchDaemons/cloak-vpn.plist".into(),
        ],
        Os::Windows => vec![
            format!(
                "powershell -ExecutionPolicy Bypass -File \"{}\"",
                os.script_file()
            ),
            "sc.exe config cloak-vpn start= disabled".into(),
        ],
    }
}

/// `cloak help kill-switch`, and the rescue file.
pub fn help_text(os: Os) -> String {
    let admin = |a: &str| os.admin(a);
    let rights = match os {
        Os::Windows => {
            "\n  Run these commands in an Administrator terminal: open the Start menu,\n  \
             type \"terminal\" (or \"PowerShell\"), right-click it, \"Run as administrator\".\n"
        }
        _ => "",
    };
    let settings = format!("{}{}vpn.toml", os.settings_dir(), os.sep());
    let last: String = last_resort(os)
        .iter()
        .map(|c| format!("    {c}\n"))
        .collect();
    let windows_last = if os == Os::Windows {
        format!(
            "  The script removes cloak's firewall filters (the Windows Filtering\n  \
             Platform sublayer {{{}}}), which otherwise stay even across restarts\n  \
             and after cloak is uninstalled. The second line stops the cloak-vpn\n  \
             service starting at boot (`sc.exe config cloak-vpn start= auto` undoes it).\n",
            sublayer_guid()
        )
    } else {
        String::new()
    };
    format!(
        "cloak's kill switch: when your internet is blocked
==================================================

WHAT IT IS
  The system-wide VPN (`cloak up`) has a kill switch. While it's on, nothing
  on this computer can reach the internet except through the VPN, so nothing
  leaks out if the VPN stops. The local network (your router, printers)
  still works.

WHY YOUR INTERNET IS BLOCKED
  The kill switch stays on whenever the VPN isn't working: from the moment
  the computer starts until the VPN is up (when it's installed as a
  service), after the VPN crashed or failed to start, and after shutting
  down with it on. Until the VPN works again, or you turn the kill switch
  off, websites, mail and updates can't get through.
{rights}
  What it's doing now:      cloak status

1. START THE VPN
    {up}
  Once it's up, everything works again, through the VPN.

2. OR TURN THE KILL SWITCH OFF
    {down}
  This stops the VPN and lifts the kill switch: your traffic then goes out
  directly, outside the VPN, until you start it again.

IF `cloak up` KEEPS FAILING
  - Read why:               cloak status
    and its log:            {log}
  - Check the VPN settings: {check}
    (the settings file is {settings})
  - Enter your VPN provider's details again: {setup}
  - Until it's fixed, turn the kill switch off: {down}

STOP IT COMING BACK AT BOOT
    {uninstall}
  or keep the service and set   kill_switch = false   in {settings}

LAST RESORT: IF THE cloak COMMAND ITSELF DOESN'T WORK (missing or broken)
  These lift the kill switch with the system's own tools:
{last}{windows_last}
This text is also in {file}.
",
        up = admin("up"),
        down = admin("down"),
        log = os.log(),
        check = admin("check"),
        setup = admin("setup"),
        uninstall = admin("service uninstall"),
        file = os.help_file(),
    )
}

/// The Windows unblock script: removes every filter in cloak's sublayer,
/// then the sublayer, with nothing but PowerShell.
pub fn unblock_script() -> String {
    format!(
        r#"# Lifts cloak's kill switch without cloak: removes its Windows Filtering
# Platform filters (sublayer {{{guid}}}), which stay across restarts.
# Your traffic then goes out directly, outside the VPN.
# In an Administrator terminal:
#   powershell -ExecutionPolicy Bypass -File "{path}"
$ErrorActionPreference = 'Stop'
Stop-Service -Name cloak-vpn -ErrorAction SilentlyContinue
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class CloakUnblock {{
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineOpen0(IntPtr server, uint authn, IntPtr identity, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterCreateEnumHandle0(IntPtr engine, IntPtr template, out IntPtr handle);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterEnum0(IntPtr engine, IntPtr handle, uint wanted, out IntPtr entries, out uint got);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engine, IntPtr handle);
    [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDeleteById0(IntPtr engine, ulong id);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    static void Check(string what, uint r) {{
        if (r != 0) throw new Exception(what + ": error 0x" + r.ToString("x"));
    }}
    public static int Run() {{
        Guid sublayer = new Guid("{guid}");
        IntPtr engine;
        Check("opening the firewall", FwpmEngineOpen0(IntPtr.Zero, 0xFFFFFFFF, IntPtr.Zero, IntPtr.Zero, out engine));
        List<ulong> ids = new List<ulong>();
        IntPtr handle;
        Check("listing filters", FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out handle));
        while (true) {{
            IntPtr entries;
            uint got;
            Check("listing filters", FwpmFilterEnum0(engine, handle, 256, out entries, out got));
            for (int i = 0; i < got; i++) {{
                IntPtr f = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                byte[] key = new byte[16];
                Marshal.Copy(IntPtr.Add(f, {sub}), key, 0, 16);
                if (new Guid(key) == sublayer) ids.Add((ulong)Marshal.ReadInt64(IntPtr.Add(f, {id})));
            }}
            FwpmFreeMemory0(ref entries);
            if (got < 256) break;
        }}
        FwpmFilterDestroyEnumHandle0(engine, handle);
        foreach (ulong id in ids) Check("removing a filter", FwpmFilterDeleteById0(engine, id));
        FwpmSubLayerDeleteByKey0(engine, ref sublayer);
        FwpmEngineClose0(engine);
        return ids.Count;
    }}
}}
'@
$n = [CloakUnblock]::Run()
"Removed $n kill switch filters: your traffic now goes out directly, outside the VPN."
"To stop the cloak-vpn service starting at boot: sc.exe config cloak-vpn start= disabled"
"#,
        guid = sublayer_guid(),
        path = Os::Windows.script_file(),
        sub = FILTER_SUBLAYER_OFFSET,
        id = FILTER_ID_OFFSET,
    )
}

/// Writes the rescue text (and, on Windows, the unblock script) next to
/// vpn.toml, readable by everyone; returns the text's path. Done when the
/// kill switch may be used: `service install`, `up`.
pub fn write_files() -> Result<PathBuf, String> {
    let os = Os::this();
    let dir = PathBuf::from(os.settings_dir());
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut files = vec![(dir.join(HELP_FILE), help_text(os))];
    if os == Os::Windows {
        files.push((dir.join(SCRIPT_FILE), unblock_script()));
    }
    for (path, text) in &files {
        // Windows' own tools read it: its line endings.
        let text = if os == Os::Windows {
            text.replace('\n', "\r\n")
        } else {
            text.clone()
        };
        if std::fs::read_to_string(path).is_ok_and(|t| t == text) {
            continue;
        }
        let _ = std::fs::remove_file(path);
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
        }
    }
    Ok(dir.join(HELP_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_help_is_complete_on_every_system() {
        for os in [Os::Linux, Os::MacOs, Os::Windows] {
            let t = help_text(os);
            for needed in [
                "WHY YOUR INTERNET IS BLOCKED",
                &os.admin("up"),
                &os.admin("down"),
                "goes out",
                "cloak status",
                &os.admin("check"),
                &os.admin("service uninstall"),
                "kill_switch = false",
                "LAST RESORT",
                &os.help_file(),
            ] {
                assert!(t.contains(needed), "{os:?}: no {needed:?} in\n{t}");
            }
            for line in last_resort(os) {
                assert!(t.contains(&line), "{os:?}: {line}");
            }
            assert!(!t.contains("http"), "no links: they can't be opened");
        }
    }

    /// The raw commands name what the kill switch really uses.
    #[test]
    fn the_last_resort_names_the_real_rules() {
        let linux = last_resort(Os::Linux).join("\n");
        assert!(linux.contains("nft delete table inet cloak_vpn"), "{linux}");
        assert!(linux.contains("cloak-vpn-killswitch.service"), "{linux}");
        let mac = last_resort(Os::MacOs).join("\n");
        assert!(mac.contains("pfctl -a com.apple/cloak-vpn -F all"), "{mac}");
        assert!(mac.contains("/Library/LaunchDaemons/cloak-vpn-killswitch.plist"));
        assert_eq!(sublayer_guid(), "6c0a7e1d-2b5f-4c3a-9e8d-c10ac10a0001");
        let script = unblock_script();
        assert!(script.contains(&format!("new Guid(\"{}\")", sublayer_guid())));
        assert!(script.contains("IntPtr.Add(f, 80)") && script.contains("IntPtr.Add(f, 176)"));
        assert!(help_text(Os::Windows).contains(SCRIPT_FILE));
    }

    /// docs/troubleshooting.md quotes the text for each system, and the
    /// README the raw commands: they must say what the program says.
    /// (Skipped outside the repository, as in the published crate.)
    #[test]
    fn the_documentation_quotes_the_help() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let Ok(docs) = std::fs::read_to_string(format!("{root}/docs/troubleshooting.md")) else {
            return;
        };
        let readme = std::fs::read_to_string(format!("{root}/README.md")).unwrap();
        // A Windows checkout may end its lines with \r\n.
        let (docs, readme) = (docs.replace("\r\n", "\n"), readme.replace("\r\n", "\n"));
        for os in [Os::Linux, Os::MacOs, Os::Windows] {
            // On Windows the paths come from %ProgramData%, which the
            // documentation writes as it usually is.
            if !cfg!(windows) || os != Os::Windows {
                let text = help_text(os);
                assert!(
                    docs.contains(text.trim_end()),
                    "docs/troubleshooting.md doesn't quote the {os:?} help:\n{text}"
                );
            }
            for line in last_resort(os) {
                let command = line.split("    (").next().unwrap();
                let command = command.replace(r"C:\ProgramData", "%ProgramData%");
                for (name, text) in [("docs/troubleshooting.md", &docs), ("README.md", &readme)] {
                    assert!(text.contains(&command), "{name} lacks {command}");
                }
            }
        }
    }

    /// The same names as the rules themselves.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_last_resort_matches_the_nftables_rules() {
        let config = crate::config::Config::parse("").unwrap();
        let script = crate::system::nft_replace_script(&config);
        assert!(
            script.contains(&format!("table inet {NFT_TABLE}")),
            "{script}"
        );
    }
}
