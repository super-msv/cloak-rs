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
      msg({ at: now - 86400 * 9, from: "jo", text: "here's the photo set" }),
    ],
    "g:team": [
      msg({ at: now - 7200, kind: "system", text: "you started the group with sam, jo" }),
      msg({ at: now - 7000, from: "sam", text: "hi all 👋" }),
      msg({ at: now - 6900, from: "rin (via sam)", text: "hey! sam added me, nice to meet you both" }),
      msg({ at: now - 6800, mine: true, from: "you", text: "welcome rin. standup at 10 tomorrow?", state: "sent" }),
      msg({ at: now - 6700, from: "jo", text: "works for me", reactions: [{ key: "a1".repeat(32), name: "sam", emoji: "👍" }, { key: "ee".repeat(32), name: "you", emoji: "👍" }, { key: "c3".repeat(32), name: "rin (via sam)", emoji: "🙏" }] }),
      msg({ at: now - 6650, from: "jo", text: "I'll bring the draft" }),
      msg({ at: now - 300, from: "rin (via sam)", kind: "file", file: { name: "roadmap-q1.pdf", size: 1_840_000, path: "/tmp/roadmap.pdf", folder: false } }),
    ],
  };
  const convs = () => [
    { id: "c:" + sam, kind: "contact", name: "sam", key: sam, safety: "41907 22815 63047 90126", unread: 0 },
    { id: "c:" + jo, kind: "contact", name: "jo", key: jo, safety: "12093 88412 50277 31908", unread: 0 },
    { id: "c:" + mo, kind: "contact", name: "mo", key: mo, safety: "77120 04519 38862 11407", unread: 0 },
    { id: "c:" + alex, kind: "contact", name: "Alexandra Konstantinopoulou-Reyes", key: alex, safety: "50912 77341 09218 66420", unread: 3 },
    {
      id: "g:team", kind: "group", name: "team", unread: 2, members: [
        { name: "you", key: key("ee"), verified: true, me: true },
        { name: "sam", key: sam, verified: true, me: false },
        { name: "jo", key: jo, verified: true, me: false },
        { name: "rin (via sam)", key: rin, verified: false, me: false },
      ],
    },
  ].map((c) => ({ ...c, last: (history[c.id] || []).slice(-1)[0] || null })).filter(() => !window.MOCK_EMPTY);

  const settings = { relay: "wss://relay.cloak-rs.com", vpn: true, notify: true, history: true, downloads: null };
  const emit = (name, payload) => (handlers[name] || []).forEach((f) => f({ payload }));
  window.MOCK = { emit, history, sam, jo, rin, alex, key, nextJob: () => nextJob };

  const answers = {
    overview: () => ({
      me: { key: key("ee"), age: "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq", linked: false },
      convs: convs(), settings, status: { route: "vpn", note: "", vpn_ready: true },
      downloads: "/home/you/Downloads", version: "0.6.0",
    }),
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
    dialog: { open: async (o) => (o && o.directory ? "/home/you/Downloads" : o && o.multiple ? ["/home/you/taxes-2025.pdf", "/home/you/receipts.zip"] : "/home/you/plans-final.pdf") },
    webview: { getCurrentWebview: () => ({ onDragDropEvent: async (fn) => { window.MOCK.drag = fn; } }) },
  };
})();
