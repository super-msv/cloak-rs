// A stand-in for the Tauri bridge, with sample people and messages, so the
// interface can be opened in a browser: preview/index.html#SCENE (see
// scene.js). Not part of the app.
"use strict";

(() => {
  const now = Math.floor(Date.now() / 1000);
  const key = (n) => n.repeat(64).slice(0, 64);
  const handlers = {};
  let nextJob = 100;
  const id = () => Math.random().toString(16).slice(2);
  const msg = (o) => ({ id: id(), state: "", file: null, text: "", kind: "text", mine: false, from: "", ...o });

  const sam = key("a1"), jo = key("b7"), rin = key("c3"), mo = key("d9"), alex = key("e4");
  const history = {
    ["c:" + sam]: [
      msg({ at: now - 86400 * 2, from: "sam", text: "did the build go through?" }),
      msg({ at: now - 86400 * 2 + 40, mine: true, from: "you", text: "yes, all green. sending you the logs", state: "sent" }),
      msg({ at: now - 86400 * 2 + 70, mine: true, from: "you", kind: "file", state: "sent", file: { name: "build-2025-12-16.log", size: 482113, path: "/tmp/build.log", folder: false } }),
      msg({ at: now - 3600 * 3, from: "sam", text: "Thanks. One more thing: can you look at the staging config before Thursday? The relay timeout looks too short to me." }),
      msg({ at: now - 3600 * 3 + 20, from: "sam", text: "no rush", reactions: [{ key: "ee".repeat(32), name: "you", emoji: "👍" }] }),
      msg({ at: now - 3600 * 2, from: "sam", kind: "file", file: { name: "night-shift.jpg", size: 412_000, path: "sample-city.jpg", folder: false }, reactions: [{ key: "ee".repeat(32), name: "you", emoji: "❤️" }] }),
      msg({ at: now - 600, mine: true, from: "you", text: "on it now", state: "sent" }),
      msg({ at: now - 540, from: "sam", kind: "file", file: { name: "staging.toml", size: 2310, path: "/tmp/staging.toml", folder: false } }),
      msg({ at: now - 60, mine: true, from: "you", kind: "file", state: "sending", progress: 9_400_000, file: { name: "screen-recording.mp4", size: 24_800_000, path: "/tmp/rec.mp4", folder: false } }),
    ],
    ["c:" + alex]: [
      msg({ at: now - 5400, from: "Alexandra", text: "Morning! I went through the whole migration plan last night and wrote up everything that worried me. Most of it is small, but the part about rotating the relay keys while people are offline needs a proper answer before we ship, otherwise anyone who was away for more than a week loses their queued messages without ever finding out." }),
      msg({ at: now - 5300, from: "Alexandra", text: "https://example.invalid/a-really-long-link-without-any-spaces-that-should-wrap-somewhere-sensible-instead-of-overflowing" }),
      msg({ at: now - 900, mine: true, from: "you", text: "Good catch. Let me think about it and come back to you this afternoon.", state: "waiting" }),
      msg({ at: now - 840, mine: true, from: "you", text: "Also sending the draft now", state: "failed" }),
      msg({ at: now - 830, mine: true, from: "you", kind: "file", state: "failed", file: { name: "migration-plan-draft-v7-final-final-really-final.pdf", size: 3_120_000, path: "/tmp/x.pdf", folder: false } }),
    ],
    ["c:" + jo]: [
      msg({ at: now - 86400 * 9, from: "jo", text: "left you this while you were away", forward_secret: false }),
      msg({ at: now - 86400 * 9 + 30, from: "jo", text: "here's the photo set", forward_secret: false }),
      msg({ at: now - 86400 * 2, from: "jo", text: "and the rest, now that you're back", forward_secret: true }),
      msg({ at: now - 400, kind: "system", text: "jo set messages to disappear after 1 day" }),
      msg({ at: now - 300, from: "jo", text: "the door code is 4471", expires_at: now - 300 + 86400 }),
      msg({ id: "soon", at: now - 200, mine: true, from: "you", text: "got it, thanks", state: "sent", expires_at: now - 200 + 86400 }),
      msg({ at: now - 100, from: "jo", text: "delete it once you're in", expires_at: now - 100 + 86400 }),
    ],
    "g:team": [
      msg({ at: now - 7200, kind: "system", text: "you started the group with sam, jo" }),
      msg({ at: now - 7000, from: "sam", text: "hi all 👋" }),
      msg({ at: now - 6900, from: "rin (via sam)", text: "hey! sam added me, nice to meet you both" }),
      msg({ at: now - 6800, mine: true, from: "you", text: "welcome rin. standup at 10 tomorrow?", state: "sent" }),
      msg({ at: now - 6700, from: "jo", text: "works for me", reactions: [{ key: "a1".repeat(32), name: "sam", emoji: "👍" }, { key: "ee".repeat(32), name: "you", emoji: "👍" }, { key: "c3".repeat(32), name: "rin (via sam)", emoji: "🙏" }] }),
      msg({ id: "draftmsg", at: now - 6650, from: "jo", text: "I'll bring the draft" }),
      msg({ at: now - 6500, from: "sam", text: "can you add the relay numbers to it? the ones from last week", reply_to: "draftmsg" }),
      msg({ at: now - 6400, from: "jo", text: "sure, I'll pull them from the dashboard tonight", reply_to: "draftmsg" }),
      msg({ at: now - 6300, mine: true, from: "you", text: "include the eviction rate too if you can, that's the one people asked about", state: "sent", reply_to: "draftmsg" }),
      msg({ at: now - 300, from: "rin (via sam)", kind: "file", file: { name: "roadmap-q1.pdf", size: 1_840_000, path: "/tmp/roadmap.pdf", folder: false } }),
    ],
  };
  const timers = { ["c:" + jo]: 86400 };
  const convs = () => [
    { id: "c:" + sam, kind: "contact", name: "sam", key: sam, safety: "41907 22815 63047 90126 18273 64519 02938 47710", unread: 0 },
    { id: "c:" + jo, kind: "contact", name: "jo", key: jo, safety: "12093 88412 50277 31908 18273 64519 02938 47710", unread: 0 },
    { id: "c:" + mo, kind: "contact", name: "mo", key: mo, safety: "77120 04519 38862 11407 18273 64519 02938 47710", unread: 0 },
    { id: "c:" + alex, kind: "contact", name: "Alexandra Konstantinopoulou-Reyes", key: alex, safety: "50912 77341 09218 66420 18273 64519 02938 47710", unread: 3 },
    {
      id: "g:team", kind: "group", name: "team", unread: 2, members: [
        { name: "you", key: key("ee"), verified: true, me: true },
        { name: "sam", key: sam, verified: true, me: false },
        { name: "jo", key: jo, verified: true, me: false },
        { name: "rin (via sam)", key: rin, verified: false, me: false },
      ],
    },
  ].map((c) => ({ ...c, timer: timers[c.id] || 0, last: (history[c.id] || []).slice(-1)[0] || null })).filter(() => !window.MOCK_EMPTY);

  const settings = { relay: "wss://relay.cloak-rs.com", vpn: true, notify: true, history: true, downloads: null, theme: window.MOCK_THEME || "night", tray: true, keep_metadata: false };
  const providers = [
    ["mullvad", "Mullvad", "conf", "no"], ["proton", "Proton VPN", "conf", "no"], ["ivpn", "IVPN", "conf", "optional"],
    ["nordvpn", "NordVPN", "token", "no"], ["surfshark", "Surfshark", "conf", "no"], ["windscribe", "Windscribe", "conf", "required"],
    ["airvpn", "AirVPN", "conf", "required"], ["ovpn", "OVPN", "conf", "no"], ["azirevpn", "AzireVPN", "conf", "no"], ["pia", "Private Internet Access", "login", "no"],
  ].map(([id, name, needs, preshared]) => ({ id, name, needs, preshared, default_address: null,
    obfuscate: id === "mullvad" ? ["tcp", "port"] : id === "ivpn" || id === "windscribe" ? ["port"] : [],
    how: id === "mullvad" ? "Log in at https://mullvad.net/en/account/wireguard-config, generate a key,\npick any server and download the configuration file." : "Download a WireGuard config for any server." }));
  const vpnState = () => window.MOCK_VPN || "on";
  // Running, but its VPN can't connect.
  const failing = () => ({ ...status, profiles: status.profiles.map((p) => ({ ...p, endpoints: 0, countries: [], error: window.MOCK_VPN_ERROR })) });
  const status = {
    uptime: 4230, default: "default", rules: 2, vpn_paused: null, blocking: true, blocking_paused: null, blocked_domains: 148213,
    lists: [{ name: "ads", domains: 120000 }, { name: "trackers", domains: 28213 }],
    profiles: [{ name: "default", endpoints: 38, countries: ["ch", "se"], options: ["--country", "ch,se"], error: null }],
    counters: { connections: 5120, vpn: 4380, direct: 212, blocked: 498, dns_blocked: 1032, errors: 30 },
    kill_switch: true, interface: "cloak0", block_ipv6: true, udp: "block", advanced: { kill_switch: null, block_ipv6: null, udp: "direct" },
    allow: ["login.mybank.example"], deny: ["telemetry.example.com", "*.adnetwork.example"], config_allow: [], config_deny: ["doubleclick.net"],
    rules: [
      { name: "My bank", hosts: ["mybank.example"], programs: [], users: [], units: [], ips: [], ports: [], route: "direct" },
      { name: null, hosts: [], programs: ["steam"], users: [], units: [], ips: [], ports: ["27000-27100"], route: "direct" },
      { name: "No game telemetry", hosts: ["*.telemetry.games.example"], programs: [], users: [], units: [], ips: [], ports: [], route: "block" },
    ],
    config_rules: [{ name: "local network", hosts: [], programs: [], users: [], units: [], ips: ["192.168.0.0/16"], ports: [], route: "direct" }],
    added_lists: ["threats"], removed_lists: [], config_lists: ["ads"], profile_names: ["default"],
    presets: [["ads", "Ads, trackers, telemetry, malware (HaGeZi Pro). The recommended start."], ["ads-light", "A smaller ads and trackers list that almost never breaks sites."],
      ["threats", "Malware, phishing, scams, crypto-jacking."], ["doh", "Encrypted DNS (DoH) servers, so apps can't get around the blocking."], ["social", "Social networks (Facebook, TikTok, X, Instagram, …)."]].map(([name, description]) => ({ name, description })),
  };
  const sites = [["github.com", 443, "firefox", "vpn", "ch"], ["doubleclick.net", 443, "firefox", "blocked"], ["api.spotify.com", 443, "spotify", "vpn", "se"],
    ["192.168.1.20", 445, "nautilus", "direct"], ["relay.cloak-rs.com", 443, "cloak-desktop", "vpn", "ch"], ["telemetry.example.com", 443, "code", "blocked"],
    ["fonts.gstatic.com", 443, "firefox", "vpn", "ch"], ["update.example.org", 443, "updater", "failed"], ["imap.mailbox.org", 993, "thunderbird", "vpn", "se"]];
  const fakeEvent = (i, t) => {
    const [host, port, program, what, country] = sites[i % sites.length];
    return { time: t, what, host, port, route: what === "direct" ? "direct" : "default", via: what === "vpn" ? `${country}-zrh-wg-${200 + i % 7}` : null, country: country || null,
      reason: what === "blocked" ? "blocklist ads" : what === "direct" ? "rule: local network" : "default", program, error: what === "failed" ? "connection refused" : null };
  };
  const emit = (name, payload) => (handlers[name] || []).forEach((f) => f({ payload }));
  window.MOCK = { emit, history, sam, jo, rin, alex, key, nextJob: () => nextJob };

  const answers = {
    overview: () => ({
      me: { key: key("ee"), age: "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq", age_pq: "age1pq1" + "qpzry9x8gf2tvdw0s3jn54khce6mua7l".repeat(40).slice(0, 1950), linked: false },
      convs: convs(), settings, status: { route: "vpn", note: "", vpn_ready: true },
      downloads: "/home/you/Downloads", version: "0.7.0", history_key: "keychain",
    }),
    vpn_info: () => ({
      platform: "linux", state: vpnState() === "none" ? "off" : vpnState(), status: vpnState() === "on" ? (window.MOCK_VPN_ERROR ? failing() : status) : null, providers,
      configured: vpnState() === "none" ? [] : window.MOCK_CONFIGURED || [["mullvad", "Mullvad"]], credentials_dir: "/home/you/.config/cloak", config_path: "/etc/cloak/vpn.toml", note: "",
    }),
    vpn_watch: ({ on }) => {
      if (!on || vpnState() !== "on") return;
      const t0 = Date.now();
      setTimeout(() => emit("vpn-events", Array.from({ length: 40 }, (_, i) => fakeEvent(i, t0 - (40 - i) * 1300))), 50);
    },
    vpn_request: () => ({ ok: true, text: "", data: null }),
    vpn_blocked: () => window.MOCK_BLOCKED || null,
    vpn_settings: () => ({ ...status, off: true, changed: true, lists: status.lists.map((l) => ({ name: l.name, domains: null })), advanced: {}, block_ipv6: status.block_ipv6, kill_switch: status.kill_switch, udp: status.udp }),
    vpn_settings_change: () => "saved",
    vpn_options: () => ({ ...(window.MOCK_OPTIONS || { entry: null, obfuscate: null }) }),
    vpn_options_save: ({ options }) => { window.MOCK_OPTIONS = options; },
    leak_check: async () => {
      if (window.MOCK_LEAKS_WAIT) await new Promise(() => {});
      const c = (check, result, message) => ({ check, result, message });
      return { version: "0.7.0", ok: false, checks: [
        c("system-vpn", "ok", "System VPN: running; connections no rule matches go to `default`"),
        c("kill-switch", "ok", "Kill switch: on, so nothing gets out around the VPN if it stops"),
        c("vpn-address", "ok", "Address through the VPN: sites see 185.213.154.68"),
        c("dns", "ok", "DNS for cloak curl, run and socks: looked up by M247 (Switzerland) (these should be your VPN's)"),
        c("system-dns", "ok", "System DNS: goes to the system VPN (10.89.0.1), which looks names up through the VPN"),
        c("ipv6", "fail", "IPv6: neither blocked nor stopped by a kill switch, so IPv6 connections go around the VPN, from your own address"),
        c("settings-encrypted", "ok", "Settings: encrypted, with the key in your system's keychain"),
        c("versions", "warn", "Versions: this is 0.7.0, but /usr/local/bin/cloak is 0.6.0: update them to match"),
      ] };
    },
    autostart: () => false,
    search: ({ query }) => {
      const q = query.toLowerCase();
      const out = [];
      for (const [conv, msgs] of Object.entries(history)) for (const m of msgs) if (m.kind !== "system" && (m.text + " " + (m.file ? m.file.name : "")).toLowerCase().includes(q)) out.push({ conv, msg: m });
      return out.sort((a, b) => b.msg.at - a.msg.at);
    },
    history: ({ conv }) => history[conv] || [],
    code_open: () => ({ id: nextJob++, code: "7-otter-tulip" }),
    code_join: () => {
      if (window.MOCK_JOIN_FAIL) throw "Nobody is waiting on that code. It may have been used already, or it expired.";
      return { id: nextJob++, what: window.MOCK_OFFER || "file", name: window.MOCK_OFFER === "share" ? "3000" : "plans-final.pdf", size: 2_412_000 };
    },
    share_to: () => nextJob++,
    share_visit: () => nextJob++,
    group_new: () => "g:team",
    seal: ({ paths }) => paths.map((p) => p + ".age"),
    unseal: () => { throw "passphrase"; },
    set_timer: ({ conv, secs }) => {
      timers[conv] = secs;
      const text = secs ? `you set messages to disappear after ${lasting(secs)}` : "you turned off disappearing messages";
      const m = msg({ at: Math.floor(Date.now() / 1000), kind: "system", text });
      (history[conv] = history[conv] || []).push(m);
      emit("msg", { conv, msg: m, unread: false });
    },
    backup_write: () => ({ contacts: 4, groups: 1, linked: false, made: now }),
    backup_restore: () => { throw "wrong passphrase"; },
    react: ({ conv, id: mid, emoji }) => {
      const m = (history[conv] || []).find((x) => x.id === mid);
      if (!m) return;
      m.reactions = (m.reactions || []).filter((r) => r.key !== "ee".repeat(32));
      if (emoji) m.reactions.push({ key: "ee".repeat(32), name: "you", emoji });
      emit("msg", { conv, msg: { ...m }, unread: false });
    },
  };

  window.__TAURI__ = {
    core: {
      convertFileSrc: (p) => p,
      invoke: async (cmd, args) => {
        const f = answers[cmd];
        if (!f) return null;
        return f(args || {});
      },
    },
    event: { listen: async (name, fn) => { (handlers[name] = handlers[name] || []).push(fn); return () => {}; } },
    dialog: { save: async () => "/home/you/cloak-backup.age", open: async (o) => (o && o.directory ? "/home/you/Downloads" : o && o.multiple ? ["/home/you/taxes-2025.pdf", "/home/you/receipts.zip"] : "/home/you/plans-final.pdf") },
    webview: { getCurrentWebview: () => ({ onDragDropEvent: async (fn) => { window.MOCK.drag = fn; } }) },
  };
})();
