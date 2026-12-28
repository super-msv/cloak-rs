// cloak desktop. Everything shown that came from someone else goes in as
// text (textContent), never as markup.
"use strict";

const T = window.__TAURI__;
const invoke = T.core.invoke;
const listen = T.event.listen;
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

// ---------------------------------------------------------------- helpers

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "style") el.style.cssText = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const PATHS = {
  plus: '<path d="M12 5v14M5 12h14"/>',
  back: '<path d="M15 6l-6 6 6 6"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  send: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  clip: '<path d="m21.4 11.6-9.2 9.2a6 6 0 0 1-8.5-8.5l9.2-9.2a4 4 0 0 1 5.7 5.7l-9.2 9.2a2 2 0 0 1-2.8-2.8l8.5-8.5"/>',
  file: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  checks: '<path d="m2 12.5 4.5 4.5L16 7.5M12 15.5l1.5 1.5L23 7.5"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  alert: '<circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16.5v.01"/>',
  lock: '<rect x="4" y="10.5" width="16" height="10" rx="2.5"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/>',
  unlock: '<rect x="4" y="10.5" width="16" height="10" rx="2.5"/><path d="M8 10.5V7a4 4 0 0 1 7.7-1.5"/>',
  shield: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6z"/><path d="m9 12 2 2 4-4"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.5a6.5 6.5 0 0 1 3.5 5.5"/>',
  link: '<path d="M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1 1"/><path d="M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1-1"/>',
  chat: '<path d="M21 12a8 8 0 0 1-11.6 7.1L4 20.5l1.4-4.8A8 8 0 1 1 21 12z"/>',
  upload: '<path d="M12 16V4M6.5 9.5 12 4l5.5 5.5M4 16v2.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V16"/>',
  port: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4M7 9l2 2-2 2M12 13h4"/>',
  devices: '<rect x="2.5" y="4" width="13" height="10" rx="1.5"/><path d="M6 18h6M9 14v4"/><rect x="17" y="8" width="4.5" height="11" rx="1.2"/>',
  handshake: '<path d="M8 12.5 11 15.5a1.4 1.4 0 0 0 2-2M10.5 10.5l3.5 3.5a1.4 1.4 0 0 0 2-2l-3.5-3.5-1.4.7a2 2 0 0 1-2.4-.4l-.1-.1a1 1 0 0 1 .2-1.6L12 5.5a3 3 0 0 1 3 0l2 1.2h3.5v7H18M3.5 6.7H7l1.5-1M3.5 13.7H6"/>',
  open: '<path d="M14 4h6v6M20 4l-9 9M18 14v4.5A1.5 1.5 0 0 1 16.5 20h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.01"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2.5"/><path d="M16 8V5.5A1.5 1.5 0 0 0 14.5 4h-9A1.5 1.5 0 0 0 4 5.5v9A1.5 1.5 0 0 0 5.5 16H8"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M17 6l3 3M15 8l2 2"/>',
  bolt: '<path d="M13 3 5 14h6l-1 7 8-11h-6z"/>',
  reply: '<path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>',
  power: '<path d="M12 3v8"/><path d="M6.4 6.6a8 8 0 1 0 11.2 0"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  pause: '<path d="M9 5v14M15 5v14"/>',
  play: '<path d="M7 4.5v15l12-7.5z"/>',
  trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4h6v3"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  up: '<path d="m6 15 6-6 6 6"/>',
  down: '<path d="m6 9 6 6 6-6"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="m13.5 6.5 4 4"/>',
  timer: '<circle cx="12" cy="13.5" r="7.5"/><path d="M12 9.5v4l2.5 1.5M9.5 3h5M18.5 6.5l1.5-1.5"/>',
  archive: '<rect x="3" y="4" width="18" height="5" rx="1.5"/><path d="M5 9v9.5A1.5 1.5 0 0 0 6.5 20h11a1.5 1.5 0 0 0 1.5-1.5V9M10 13h4"/>',
};

function icon(name, cls) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("class", "i" + (cls ? " " + cls : ""));
  s.innerHTML = PATHS[name]; // our own constants
  return s;
}

function hash(text) {
  let x = 2166136261;
  for (const c of text) x = Math.imul(x ^ c.codePointAt(0), 16777619);
  return x >>> 0;
}

function hues(seed) {
  const n = hash(seed || "?");
  // Within the night palette: cyan through blue and violet to rose.
  const h1 = 175 + (n % 170);
  return `--h1:${h1};--h2:${h1 + 25 + ((n >> 9) % 30)}`;
}

function initials(name) {
  const parts = (name || "?").replace(/[(].*$/, "").trim().split(/[\s._-]+/).filter(Boolean);
  const s = parts.length > 1 ? parts[0][0] + parts[1][0] : [...(parts[0] || "?")][0];
  return s.toUpperCase();
}

function avatar(c, size) {
  if (c.kind === "live") return h("div", { class: "avatar live " + (size || "") }, icon("bolt"));
  if (c.kind === "self") return h("div", { class: "avatar " + (size || ""), style: hues(c.key) }, icon("devices"));
  return h("div", {
    class: "avatar " + (c.kind === "group" ? "group " : "") + (size || ""),
    style: hues(c.key || c.id),
    text: initials(c.name),
  });
}

function size(n) {
  if (n == null) return "";
  if (n < 1000) return `${n} bytes`;
  const u = ["kB", "MB", "GB", "TB"];
  let v = n / 1000, i = 0;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${u[i]}`;
}

function clock(at) {
  return new Date(at * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

function dayName(at) {
  const d = new Date(at * 1000), now = new Date();
  const start = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const days = Math.round((start(now) - start(d)) / 86400000);
  if (days === 0) return "Today";
  if (days === 1) return "Yesterday";
  if (days < 7) return d.toLocaleDateString([], { weekday: "long" });
  return d.toLocaleDateString([], { day: "numeric", month: "long", year: d.getFullYear() === now.getFullYear() ? undefined : "numeric" });
}

function when(at) {
  const secs = Date.now() / 1000 - at;
  if (secs < 60) return "now";
  if (secs < 3600) return `${Math.floor(secs / 60)}m`;
  const d = dayName(at);
  if (d === "Today") return clock(at);
  if (d === "Yesterday") return "Yesterday";
  return new Date(at * 1000).toLocaleDateString([], secs < 6 * 86400 ? { weekday: "short" } : { day: "numeric", month: "short" });
}

// A disappearing-messages timer in words, like the command line's: "1 day",
// "8 hours", "off".
function lasting(secs) {
  if (!secs) return "off";
  const units = [[604800, "week"], [86400, "day"], [3600, "hour"], [60, "minute"]];
  const [u, name] = units.find(([u]) => secs >= u && secs % u === 0) || [1, "second"];
  const n = secs / u;
  return n === 1 ? `1 ${name}` : `${n} ${name}s`;
}

// How long until a disappearing message goes: "in 3 hours".
function untilGone(at) {
  const secs = at - Date.now() / 1000;
  if (secs < 60) return "in under a minute";
  const [u, name] = [[86400, "day"], [3600, "hour"], [60, "minute"]].find(([u]) => secs >= u);
  const n = Math.round(secs / u);
  return n === 1 ? `in 1 ${name}` : `in ${n} ${name}s`;
}

function toast(text, bad) {
  // Locked: nothing on screen but the lock.
  if (S.locked) return;
  const t = h("div", { class: "toast" + (bad ? " bad" : ""), role: bad ? "alert" : "status" }, icon(bad ? "alert" : "info"), h("span", { text }));
  const go = () => {
    if (t.classList.contains("out")) return;
    t.classList.add("out");
    setTimeout(() => t.remove(), reduced ? 0 : 260);
  };
  t.addEventListener("click", go);
  document.getElementById("toasts").append(t);
  setTimeout(go, bad ? 6500 : 3800);
}

// Our own constant strings may mark commands with `backticks`: those are
// shown as code. Everything stays text nodes.
function withCode(str) {
  return str.split("`").map((part, i) => (i % 2 ? h("code", { text: part }) : part));
}

async function copy(text, what) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const ta = h("textarea", { style: "position:fixed;opacity:0" });
    ta.value = text; document.body.append(ta); ta.select(); document.execCommand("copy"); ta.remove();
  }
  toast(`Copied ${what || ""}`.trim());
}

async function call(cmd, args) {
  try { return await invoke(cmd, args || {}); }
  catch (e) { throw new Error(typeof e === "string" ? e : (e && e.message) || String(e)); }
}

// ---------------------------------------------------------------- state

const S = {
  ov: null,            // overview from the backend
  open: null,          // open conversation ID, or null for home
  live: new Map(),     // code chats: conv ID -> { name, job, ended }
  jobs: new Map(),     // job ID -> listener
  tray: new Map(),     // long-running things shown in the rail
  rows: new Map(),     // message ID -> row element (open conversation)
  badges: new Map(),   // conv ID -> unread count last shown (pops only when it changes)
  trayEls: new Map(),  // tray ID -> its element, kept so updates don't replay the entrance
  main: null,          // the open conversation's timeline: { tl, rows, last }
  th: null,            // the open thread: { tl, rows, last, root, count, pane }
  msgs: new Map(),     // message ID -> message (open conversation)
  threads: new Map(),  // root message ID -> Set of reply IDs (open conversation)
  filter: "",
  vpn: { info: null, events: [], sel: null, q: "", kind: "all", paused: false },
};

function conv(id) {
  if (S.live.has(id)) return { id, kind: "live", name: S.live.get(id).name };
  return S.ov && S.ov.convs.find((c) => c.id === id);
}

function contacts() {
  return (S.ov ? S.ov.convs : []).filter((c) => c.kind === "contact");
}

// ---------------------------------------------------------------- rail

function preview(m) {
  if (!m) return "";
  if (m.kind === "file") return (m.mine ? "You sent " : "") + (m.file ? m.file.name : "a file");
  if (m.kind === "system") return m.text;
  return (m.mine ? "You: " : "") + m.text.split("\n")[0];
}

function renderRail() {
  const nav = document.getElementById("convs");
  const pill = document.getElementById("pill");
  nav.replaceChildren(pill);
  const q = S.filter.toLowerCase();
  const live = [...S.live.entries()].map(([id, l]) => ({ id, kind: "live", name: l.name, last: lastOf(id) }));
  const all = [...live, ...(S.ov ? S.ov.convs : [])].filter((c) => !q || c.name.toLowerCase().includes(q));
  all.sort((a, b) => (b.last ? b.last.at : 0) - (a.last ? a.last.at : 0) || a.name.localeCompare(b.name));
  const hits = q.trim().length >= 2 && S.found && S.found.q === S.filter ? S.found.list : [];
  if (!all.length && q && !hits.length) {
    nav.append(h("div", { class: "convs-empty quiet", text: `Nothing matches “${S.filter.trim()}”.` }));
  } else if (!all.length && !q) {
    nav.append(h("div", { class: "convs-empty" },
      h("div", { class: "glyph" }, icon("handshake")),
      h("b", { text: "No conversations yet" }),
      h("p", { text: "Pair with someone to message them any time. To send a file once, a code is enough." }),
      h("button", { class: "btn small primary", onclick: () => codeOpen("pair") }, "Pair with someone")));
  }
  for (const c of all) {
    const unread = c.id !== S.open && c.unread > 0;
    const el = h("button", {
      class: "conv" + (c.id === S.open ? " on" : "") + (unread ? " unread" : ""),
      "data-id": c.id,
      onclick: () => openConv(c.id),
    },
      avatar(c),
      h("div", { class: "name", text: c.kind === "group" ? c.name : c.name }),
      h("div", { class: "when", text: c.last ? when(c.last.at) : "" }),
      h("div", { class: "preview", text: preview(c.last) || subtitle(c) }),
      unread ? h("div", { class: "badge" + (S.badges.get(c.id) !== c.unread ? " pop" : ""), text: c.unread > 99 ? "99+" : c.unread }) : h("div"),
    );
    S.badges.set(c.id, unread ? c.unread : 0);
    nav.append(el);
  }
  if (hits.length) {
    nav.append(h("div", { class: "convs-section", text: hits.length >= 60 ? "Messages, newest 60" : "Messages" }));
    for (const f of hits) {
      const c = conv(f.conv);
      if (!c) continue;
      nav.append(h("button", { class: "hit", onclick: () => showFound(f.conv, f.msg.id) },
        avatar(c),
        h("div", { class: "name", text: f.msg.mine ? `You, to ${c.name}` : c.kind === "group" ? `${f.msg.from} in ${c.name}` : c.name }),
        h("div", { class: "when", text: when(f.msg.at) }),
        h("div", { class: "preview" }, ...snippet(f.msg.kind === "file" && f.msg.file ? f.msg.file.name : f.msg.text, S.filter))));
    }
  }
  movePill(false);
}

// The part of a message around the first word searched for, with the
// words marked (as text nodes: never markup from a message).
function snippet(text, query) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const flat = text.replace(/\s+/g, " ");
  const low = flat.toLowerCase();
  const at = Math.max(0, low.indexOf(words[0] || ""));
  const start = at > 40 ? flat.lastIndexOf(" ", at - 30) + 1 : 0;
  const cut = flat.slice(start, start + 160);
  const out = start ? ["…"] : [];
  const re = new RegExp("(" + words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")", "gi");
  cut.split(re).forEach((part, i) => out.push(i % 2 ? h("mark", { text: part }) : part));
  return out;
}

let searching = 0;
function searchMessages() {
  clearTimeout(searching);
  const q = S.filter;
  if (q.trim().length < 2) { S.found = null; return; }
  searching = setTimeout(async () => {
    try {
      const list = await call("search", { query: q });
      if (S.filter === q) { S.found = { q, list }; renderRail(); }
    } catch (e) { /* nothing kept, nothing found */ }
  }, 140);
}

async function showFound(id, msgId) {
  if (S.open !== id || !S.main) await openConv(id);
  if (!S.msgs.has(msgId)) return;
  const root = rootOf(msgId);
  let el;
  if (root !== msgId) { openThread(root); el = S.th && S.th.rows.get(msgId); }
  else el = S.main.rows.get(msgId);
  if (!el) return;
  el.scrollIntoView({ block: "center", behavior: reduced ? "auto" : "smooth" });
  el.classList.remove("found");
  el.offsetWidth;
  el.classList.add("found");
  setTimeout(() => el.classList.remove("found"), 2200);
}

function lastOf(id) {
  const l = S.live.get(id);
  return l && l.last;
}

function movePill(animate = true) {
  const pill = document.getElementById("pill");
  const on = document.querySelector(`.conv[data-id="${CSS.escape(S.open || "")}"]`);
  if (!on) { pill.style.opacity = 0; return; }
  if (!animate) pill.style.transition = "none";
  pill.style.transform = `translateY(${on.offsetTop}px)`;
  pill.style.opacity = 1;
  if (!animate) { pill.offsetHeight; pill.style.transition = ""; }
}

function subtitle(c) {
  if (c.kind === "group") return c.members.map((m) => (m.me ? "you" : m.name)).join(", ");
  if (c.kind === "live") return "Chat on a code";
  if (c.kind === "stranger") return "Not paired with you";
  if (c.kind === "self") return "Linked to this identity";
  return "No messages yet";
}

function renderRoute(st) {
  const b = document.getElementById("route");
  // Nothing gets out while the kill switch blocks: said here too.
  if (S.blocked) {
    b.dataset.route = "blocked";
    b.lastElementChild.textContent = blockedLine();
    b.title = "The cloak kill switch is blocking the internet: see the banner at the top.";
    return;
  }
  b.dataset.route = st.route;
  const text = {
    vpn: "Through your VPN",
    tor: "Over Tor",
    direct: "Direct: the relay sees your address",
    connecting: "Connecting",
    offline: "Can't reach the relay",
  }[st.route] || st.route;
  b.lastElementChild.textContent = text;
  b.title = st.route === "direct"
    ? "The relay can see your IP address (never your messages). Set up your VPN under System VPN, or turn off \u201cConnect to the relay directly when no VPN is set up\u201d in Settings."
    : st.route === "tor"
    ? "No VPN set up: messages go over Tor, so the relay doesn't see your address."
    : st.note || "";
}

// ---------------------------------------------------------------- tray

function trayPut(id, title, detail, waiting) {
  S.tray.set(id, { title, detail, waiting });
  renderTray();
}

function trayDrop(id) {
  S.tray.delete(id);
  renderTray();
}

function renderTray() {
  const box = document.getElementById("jobs");
  for (const [id, el] of S.trayEls) if (!S.tray.has(id)) { el.remove(); S.trayEls.delete(id); }
  for (const [id, t] of S.tray) {
    let el = S.trayEls.get(id);
    if (!el) {
      el = h("div", { class: "job" }, h("i", { class: "dot" }), h("div", { class: "what" }, h("b"), h("span")),
        h("button", { text: "Stop", "aria-label": "Stop: " + t.title, onclick: () => { call("cancel", { id }); trayDrop(id); } }));
      S.trayEls.set(id, el);
      box.append(el);
    }
    el.querySelector(".dot").className = "dot" + (t.waiting ? " wait" : "");
    el.querySelector(".what b").textContent = t.title;
    el.querySelector(".what span").textContent = t.detail || "";
    el.querySelector(".what").title = `${t.title}\n${t.detail || ""}`;
  }
}

// ---------------------------------------------------------------- home

function home() {
  leaving();
  S.open = null;
  call("viewing", { conv: null });
  S.rows.clear();
  renderRail();
  const input = h("input", {
    id: "code-input", placeholder: "7-otter-tulip", autocomplete: "off", spellcheck: "false",
    "aria-label": "A code someone gave you",
  });
  const field = h("div", { class: "codefield" },
    h("div", { class: "codeline" }, input, h("i", { class: "glow" })),
    h("button", { class: "go", "aria-label": "Use this code", onclick: () => join(input.value) }, icon("send")),
    h("div", { class: "hint", text: "Got a code? Type it to receive a file, join a chat or pair." }),
  );
  input.addEventListener("input", () => {
    input.value = input.value.toLowerCase().replace(/\s+/g, "-");
    field.classList.toggle("ready", /^\d+-[a-z]+-[a-z]+/.test(input.value));
  });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") join(input.value); });

  const tile = (ic, title, text, fn) =>
    h("button", { class: "action", onclick: fn }, h("div", { class: "ai" }, icon(ic)), h("div", { class: "at" }, h("b", { text: title }), h("span", { text })));
  const view = h("section", { class: "home view-in" },
    h("div", { class: "home-inner" },
      h("h1", { text: "Send it privately" }),
      h("p", { class: "lede", text: "End-to-end encrypted files, messages and chat. The relay only ever sees ciphertext." }),
      field,
      h("div", { class: "section-name", text: "Or start something" }),
      h("div", { class: "actions" },
        tile("upload", "Send with a code", "Drop a file here, or choose one", () => pickAndSend()),
        tile("chat", "Chat with a code", "With anyone, nothing kept", () => codeOpen("chat")),
        tile("handshake", "Pair with someone", "Then message them any time", () => codeOpen("pair")),
        tile("users", "New group", "Several contacts at once", newGroup),
        tile("port", "Share a port", "Your dev server, on their localhost", () => shareSheet()),
        tile("lock", "Seal a file", "For email or a USB stick", sealSheet),
      ),
    ),
  );
  document.getElementById("main").replaceChildren(view);
  setTimeout(() => input.focus(), 60);
}

async function pickAndSend() {
  const path = await T.dialog.open({ multiple: false, directory: false });
  if (path) codeOpen("files", { paths: [path] });
}

// ---------------------------------------------------------------- conversation

async function openConv(id) {
  const c = conv(id);
  if (!c) return home();
  const changed = S.open !== id;
  leaving();
  S.open = id;
  call("viewing", { conv: id.startsWith("x:") ? null : id });
  S.rows.clear();
  S.msgs.clear();
  S.threads.clear();
  if (c.unread) { c.unread = 0; call("mark_read", { conv: id }); }
  renderRail();
  if (changed) movePill(true);

  const tl = h("div", { class: "timeline" }, h("div", { class: "spacer" }), intro(c));
  S.main = { tl, rows: S.rows, last: null };
  const jump = h("button", { class: "jump", title: "Jump to the newest", "aria-label": "Jump to the newest message", tabindex: "-1",
    onclick: () => { tl.scrollTop = tl.scrollHeight; } }, icon("send"));
  S.stuck = true;
  tl.addEventListener("scroll", () => {
    S.stuck = tl.scrollHeight - tl.scrollTop - tl.clientHeight < 140;
    jump.classList.toggle("on", !S.stuck);
    jump.tabIndex = S.stuck ? -1 : 0;
  }, { passive: true });
  hoverPicker(tl);
  const ta = h("textarea", { rows: 1, placeholder: placeholder(c), spellcheck: "true" });
  const send = h("button", { class: "send", "aria-label": "Send" }, icon("send"));
  const box = h("div", { class: "compose-box" },
    c.kind === "live" ? null : h("button", { class: "icon-btn", title: "Send a file", "aria-label": "Send a file", onclick: attach }, icon("clip")),
    ta, send);
  const grow = () => {
    ta.style.height = "auto";
    ta.style.height = Math.min(ta.scrollHeight, 180) + "px";
    send.classList.toggle("ready", ta.value.trim().length > 0);
  };
  const submit = async () => {
    const text = ta.value;
    if (!text.trim()) return;
    ta.value = ""; grow();
    try { await call("send_text", { conv: id, text, replyTo: null }); }
    catch (e) { toast(e.message, true); }
  };
  ta.addEventListener("input", grow);
  ta.addEventListener("paste", async (e) => {
    const pics = [...((e.clipboardData && e.clipboardData.files) || [])].filter((f) => f.type.startsWith("image/"));
    if (!pics.length || c.kind === "live") return;
    e.preventDefault();
    for (const f of pics) {
      try {
        const data = new Uint8Array(await f.arrayBuffer());
        const path = await invoke("save_paste", data, { headers: { name: f.name || "pasted.png" } });
        sendFiles(id, [path]);
      } catch (x) { toast(String(x), true); }
    }
  });
  ta.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); submit(); }
  });
  send.addEventListener("click", submit);
  const live = S.live.get(id);
  if (live && live.ended) { ta.disabled = true; ta.placeholder = "This chat has ended"; }

  const view = h("section", { class: "chat" }, header(c), h("div", { class: "tl-wrap" }, tl, jump), h("div", { class: "composer" }, box, note(c)));
  document.getElementById("main").replaceChildren(h("div", { class: "split view-in" }, view));

  const msgs = c.kind === "live" ? (S.live.get(id).msgs || []) : await call("history", { conv: id });
  if (S.open !== id) return;
  for (const m of msgs) place(m, c, false);
  tl.style.scrollBehavior = "auto";
  tl.scrollTop = tl.scrollHeight;
  tl.style.scrollBehavior = "";
  ta.focus();
}

function placeholder(c) {
  if (c.kind === "group") return `Message @${c.name}`;
  if (c.kind === "live") return "Message";
  return `Message ${c.name}`;
}

function note(c) {
  if (c.kind === "contact") return h("div", { class: "compose-note", text: `If ${c.name} is offline, it waits for them up to 7 days. Drop files anywhere to send them.` });
  if (c.kind === "group") return h("div", { class: "compose-note", text: "Every member gets it, now or when they're next online. Drop files anywhere to send them." });
  if (c.kind === "live") return h("div", { class: "compose-note", text: "Nothing from this chat is kept." });
  return null;
}

function header(c) {
  let sub;
  if (c.kind === "contact") sub = h("div", { class: "sub" }, icon("shield"), `Paired, end-to-end encrypted`);
  else if (c.kind === "group") sub = h("div", { class: "sub", text: subtitle(c) });
  else if (c.kind === "live") sub = h("div", { class: "sub", text: S.live.get(c.id).ended ? "Ended" : "Live, end-to-end encrypted" });
  else sub = h("div", { class: "sub", text: subtitle(c) });
  const tools = [];
  if (c.kind === "contact" || c.kind === "group") {
    const title = c.timer ? `Messages disappear after ${lasting(c.timer)}` : "Disappearing messages: off";
    tools.push(h("button", { class: "icon-btn timer-btn" + (c.timer ? " on" : ""), title, "aria-label": title, onclick: () => timerSheet(c) },
      icon("timer"), c.timer ? h("span", { text: lasting(c.timer).replace(/ (\w)\w*$/, "$1") }) : null));
  }
  if (c.kind === "contact") {
    tools.push(h("button", { class: "icon-btn", title: "Share a port with " + c.name, "aria-label": "Share a port", onclick: () => shareSheet(c.name) }, icon("port")));
    tools.push(h("button", { class: "icon-btn", title: "About " + c.name, "aria-label": "About", onclick: () => contactSheet(c) }, icon("info")));
  }
  if (c.kind === "group") tools.push(h("button", { class: "icon-btn", title: "Members", "aria-label": "Members", onclick: () => groupSheet(c) }, icon("users")));
  if (c.kind === "live" && !S.live.get(c.id).ended) {
    tools.push(h("button", { class: "btn small ghost", text: "End chat", onclick: () => { call("cancel", { id: S.live.get(c.id).job }); endLive(c.id); } }));
  }
  return h("header", { class: "chat-head" }, avatar(c), h("div", { class: "who" }, h("h2", { text: c.name }), sub), ...tools);
}

function intro(c) {
  let text;
  if (c.kind === "contact") text = `You paired with ${c.name}. Messages and files are end-to-end encrypted, and wait in their mailbox if they're offline.`;
  else if (c.kind === "group") text = "Everyone signs what they send, so nobody can pose as someone else. Removing a member gives the group new keys.";
  else if (c.kind === "live") text = "A chat on a code: live while you're both here, and nothing is kept.";
  else if (c.kind === "self") text = "Things from your other linked devices.";
  else text = `${c.name} is in one of your groups, but you haven't paired. Compare safety numbers in person to be sure it's them.`;
  return h("div", { class: "intro" }, avatar(c, "lg"), h("h3", { text: c.name }), h("div", { text }));
}

function addRow(P, m, c, animate) {
  const tl = P.tl;
  const existing = P.rows.get(m.id);
  if (existing) {
    const before = new Set([...existing.querySelectorAll(".react")].map((p) => p.dataset.k));
    const after = new Set((m.reactions || []).map((r) => r.emoji));
    const changed = new Set();
    for (const e of after) {
      const k = e + (m.reactions || []).filter((r) => r.emoji === e).length;
      if (!before.has(k)) changed.add(k);
    }
    const fresh = row(m, c, existing.classList.contains("first"), changed, P);
    for (const k of ["hovered", "pick-above", "pick-below", "in-thread"]) if (existing.classList.contains(k)) fresh.classList.add(k);
    if (!existing.classList.contains("last")) fresh.classList.remove("last");
    existing.replaceWith(fresh);
    P.rows.set(m.id, fresh);
    return;
  }
  const prev = P.last;
  if (!prev || dayName(prev.at) !== dayName(m.at)) tl.append(h("div", { class: "day", text: dayName(m.at) }));
  if (m.kind === "system") {
    const el = h("div", { class: "sys", text: m.text });
    tl.append(el);
    P.rows.set(m.id, el);
    P.last = m;
    return;
  }
  const first = !prev || prev.kind === "system" || prev.mine !== m.mine || prev.from !== m.from || m.at - prev.at > 300 || dayName(prev.at) !== dayName(m.at);
  if (!first) {
    const p = P.rows.get(prev.id);
    if (p) p.classList.remove("last");
  }
  const el = row(m, c, first, null, P);
  if (animate && !reduced) el.classList.add("enter");
  tl.append(el);
  P.rows.set(m.id, el);
  P.last = m;
}

const MEDIA = /\.(png|jpe?g|gif|webp|avif|bmp|mp4|webm|mov|m4v|ogv)$/i;
const VIDEO = /\.(mp4|webm|mov|m4v|ogv)$/i;
const EMOJI = ["❤️", "👍", "😂", "😮", "😢", "🔥"];

// The reactions as our own glyphs: they look the same everywhere, emoji
// font or not. (On the wire they're ordinary emoji.)
const INK = "#2b1d00";
const FACE = '<circle cx="12" cy="12" r="10" fill="#fad628"/><circle cx="12" cy="12" r="10" fill="none" stroke="#e0a400" stroke-opacity=".5"/>';
const GLYPHS = {
  "❤️": '<path d="M12 20.6s-8.4-4.9-8.4-11.1A4.6 4.6 0 0 1 12 6.8a4.6 4.6 0 0 1 8.4 2.7c0 6.2-8.4 11.1-8.4 11.1z" fill="#fb5078"/><path d="M7.1 8.4a2.6 2.6 0 0 1 2.4-1.3" stroke="#fff" stroke-opacity=".65" stroke-width="1.5" fill="none" stroke-linecap="round"/>',
  "👍": '<path d="M3.5 11a1 1 0 0 1 1-1H7v10H4.5a1 1 0 0 1-1-1z" fill="#e0a400"/><path d="M8.5 10 11.4 3.9a1.9 1.9 0 0 1 3.5 1.3L14.2 9h4.3a2 2 0 0 1 2 2.4l-1.3 6.9a2 2 0 0 1-2 1.7H8.5z" fill="#fad628"/>',
  "😂": FACE + `<path d="M6.8 9.6q1.6-1.8 3.2 0M14 9.6q1.6-1.8 3.2 0" stroke="${INK}" stroke-width="1.6" fill="none" stroke-linecap="round"/><path d="M6.4 13.2h11.2a5.6 5.6 0 0 1-11.2 0z" fill="${INK}"/><path d="M9.2 17.4a4.6 4.6 0 0 0 5.6 0 3 3 0 0 0-5.6 0z" fill="#fb5078"/><path d="M3.6 10.6c-1.2 1.8-1.6 3-.7 3.7.9.7 2 0 1.9-1.3zM20.4 10.6c1.2 1.8 1.6 3 .7 3.7-.9.7-2 0-1.9-1.3z" fill="#00ecff"/>`,
  "😮": FACE + `<circle cx="8.6" cy="9.6" r="1.4" fill="${INK}"/><circle cx="15.4" cy="9.6" r="1.4" fill="${INK}"/><ellipse cx="12" cy="15.6" rx="2.5" ry="3.1" fill="${INK}"/>`,
  "😢": FACE + `<circle cx="8.6" cy="10" r="1.3" fill="${INK}"/><circle cx="15.4" cy="10" r="1.3" fill="${INK}"/><path d="M8.6 17q3.4-3 6.8 0" stroke="${INK}" stroke-width="1.6" fill="none" stroke-linecap="round"/><path d="M16.2 12.2c-1 1.6-1.4 2.7-.6 3.3.8.6 1.9 0 1.8-1.1z" fill="#00ecff"/>`,
  "🔥": '<path d="M12 2.4c.7 3.3 5.8 5.9 5.8 11.3a5.8 5.8 0 0 1-11.6 0c0-2.7 1.5-4.4 2.8-5.5.1 1.7.7 2.8 1.8 3.3C10.2 8.7 11 5.3 12 2.4z" fill="#ff5a36"/><path d="M12 11.6c.4 1.7 2.8 2.7 2.8 5a2.8 2.8 0 0 1-5.6 0c0-1.4.8-2.2 1.4-2.7.1.8.4 1.3.9 1.5 0-1.3.2-2.5.5-3.8z" fill="#fad628"/>',
};

function emoji(e) {
  const g = GLYPHS[e];
  if (!g) return h("span", { class: "emo", text: e });
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("class", "emo");
  s.setAttribute("aria-hidden", "true");
  s.innerHTML = g; // our own constants
  return s;
}

function canReact(m, c) {
  return (c.kind === "contact" || c.kind === "group") && m.kind !== "system" && !["sending", "waiting", "failed"].includes(m.state);
}

function myReaction(m) {
  const r = (m.reactions || []).find((x) => S.ov && x.key === S.ov.me.key);
  return r ? r.emoji : "";
}

async function react(m, emoji) {
  const now = myReaction(m);
  try { await call("react", { conv: S.open, id: m.id, emoji: now === emoji ? "" : emoji }); }
  catch (e) { toast(e.message, true); }
}

function reactions(m, fresh) {
  const by = new Map();
  for (const r of m.reactions || []) {
    const e = by.get(r.emoji) || { names: [], mine: false };
    e.names.push(r.name);
    if (S.ov && r.key === S.ov.me.key) e.mine = true;
    by.set(r.emoji, e);
  }
  if (!by.size) return null;
  return h("div", { class: "reacts" }, ...[...by.entries()].map(([emoji, e]) =>
    h("button", {
      class: "react" + (e.mine ? " mine" : "") + (fresh && fresh.has(emoji + e.names.length) ? " new" : ""),
      "data-k": emoji + e.names.length,
      title: e.names.join(", "),
      "aria-label": emoji,
      onclick: () => react(m, emoji),
    }, globalThis.emoji(emoji), e.names.length > 1 ? h("b", { text: e.names.length }) : null)));
}

function picker(m, threadable) {
  const mine = myReaction(m);
  return h("div", { class: "picker", role: "toolbar", "aria-label": "React" },
    ...EMOJI.map((e) => h("button", { class: e === mine ? "on" : "", "aria-label": "React " + e, onclick: () => react(m, e) }, emoji(e))),
    threadable ? h("i", { class: "pick-sep" }) : null,
    threadable ? h("button", { class: "pick-reply", title: "Reply in a thread", "aria-label": "Reply in a thread", onclick: () => openThread(rootOf(m.id)) }, icon("reply")) : null,
    h("i", { class: "pick-sep" }),
    h("button", { class: "pick-reply", title: "Delete", "aria-label": "Delete this message", onclick: () => deleteSheet(m) }, icon("trash")));
}

// Deleting a message: from your history, or (yours, in a conversation
// with a contact or a group) from theirs too.
function deleteSheet(m) {
  const id = S.open;
  const c = conv(id);
  const shared = m.mine && c && (c.kind === "contact" || c.kind === "group") && !["sending", "waiting", "failed"].includes(m.state);
  const who = c && c.kind === "group" ? "the group's members" : (c ? c.name : "them");
  sheet((s) => {
    const err = h("div");
    const go = (everyone) => async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      try { await call("delete_messages", { conv: id, ids: [m.id], everyone }); s.close(); }
      catch (x) { b.disabled = false; err.replaceChildren(errLine(x.message)); }
    };
    s.show(h("h2", { text: "Delete this message?" }),
      h("p", { class: "lede", text: shared
        ? `Delete it for everyone and ${who} no longer see it in cloak, once their app next checks. A copy they already made (a screenshot, a saved file) stays theirs.`
        : "It goes from your history on this computer. Anyone who has it keeps their copy." }),
      err,
      h("div", { class: "foot" },
        h("button", { class: "btn ghost", text: "Cancel", onclick: s.close }),
        h("button", { class: "btn" + (shared ? " ghost" : " solid danger"), text: "Delete for me", onclick: go(false) }),
        shared ? h("button", { class: "btn solid danger", text: "Delete for everyone", onclick: go(true) }) : null));
  });
}

function mediaCard(m) {
  const f = m.file;
  const src = T.core.convertFileSrc(f.path);
  const box = h("div", { class: "media" });
  if (VIDEO.test(f.path)) {
    box.classList.add("loaded");
    box.append(h("video", { src, controls: true, preload: "metadata", playsinline: true }));
  } else {
    const img = h("img", { src, alt: f.name, draggable: "false", onclick: () => lightbox(src, f.name) });
    img.addEventListener("load", () => { box.classList.add("loaded"); stick(); });
    img.addEventListener("error", () => box.replaceWith(fileCard(m)));
    box.append(img);
  }
  if (m.state === "sending" || m.state === "waiting") {
    const bar = h("div", { class: "bar" + (m.state === "waiting" || !f.size ? " wait" : "") }, h("i"));
    if (m.progress != null && f.size) bar.firstChild.style.width = Math.min(100, (100 * m.progress) / f.size) + "%";
    box.append(bar);
  } else {
    box.append(h("div", { class: "media-tools" },
      h("button", { class: "icon-btn", title: "Show in folder", "aria-label": "Show in folder", onclick: () => call("reveal", { path: f.path }) }, icon("folder"))));
  }
  return box;
}

function lightbox(src, name) {
  const close = () => { lb.classList.add("out"); document.removeEventListener("keydown", esc); setTimeout(() => lb.remove(), reduced ? 0 : 220); };
  const esc = (e) => { if (e.key === "Escape") close(); };
  const lb = h("div", { class: "lightbox", onclick: close }, h("img", { src, alt: name }), h("div", { class: "lb-name", text: name }));
  document.addEventListener("keydown", esc);
  document.body.append(lb);
}

// Keeps the newest message in view while pictures load, if it was.
function stick() {
  const tl = document.querySelector(".timeline");
  if (tl && S.stuck) tl.scrollTop = tl.scrollHeight;
}

// The reaction picker sits beside a message when there's room, otherwise
// above it, or below it when the message is at the top of the view.
function placePicker(r, tl) {
  const p = r.querySelector(".picker");
  if (!p) return;
  r.classList.remove("pick-above", "pick-below");
  const box = tl.getBoundingClientRect(), b = r.getBoundingClientRect(), w = p.offsetWidth;
  const fits = r.classList.contains("mine") ? b.left - 6 - w >= box.left + 8 : b.right + 6 + w <= box.right - 8;
  if (fits) return;
  r.classList.add(b.top - box.top >= p.offsetHeight + 16 ? "pick-above" : "pick-below");
}

function row(m, c, first, fresh, P) {
  const plain = !m.mine && m.forward_secret === false;
  const el = h("div", { class: "row last" + (m.mine ? " mine" : "") + (first ? " first" : "") + (m.state === "failed" ? " failed" : "") + (m.state === "waiting" ? " waiting" : "") + (plain ? " no-fs" : "") + (m.expires_at ? " fleeting" : ""), style: hues(m.from) });
  if (first && !m.mine && (c.kind === "group")) el.append(h("div", { class: "from", text: m.from }));
  if (m.kind === "file" && m.file && m.file.path && MEDIA.test(m.file.path) && m.state !== "failed") el.append(mediaCard(m));
  else if (m.kind === "file") el.append(fileCard(m));
  else el.append(h("div", { class: "bubble", text: m.text, ondblclick: () => canReact(m, c) && react(m, "❤️") }));
  if (m.reply_to && P === S.main && !S.msgs.has(m.reply_to)) el.prepend(h("div", { class: "replied", text: "Replying to an earlier message" }));
  if (canReact(m, c)) el.append(picker(m, P === S.main));
  if (m.kind !== "system") el.addEventListener("contextmenu", (e) => { e.preventDefault(); deleteSheet(m); });
  const r = reactions(m, fresh);
  if (r) el.append(r);
  const kids = P === S.main && S.threads.get(m.id);
  if (kids && kids.size) el.append(threadChip(m.id, kids));
  const meta = h("div", { class: "meta" }, clock(m.at));
  if (m.mine) {
    if (m.state === "sending") meta.append(icon("clock"));
    else if (m.state === "waiting") meta.append(h("span", { text: c.kind === "group" ? "Waiting for them to come online" : `Waiting for ${c.name} to come online` }));
    else if (m.state === "failed") meta.append(h("span", { class: "failed" }, icon("alert"), "Not sent"));
    else meta.append(icon("check", "sent-mark"));
  }
  if (plain) {
    const why = "Not forward secret: sent before forward secrecy was set up with this contact, or while you were away for over a week";
    meta.append(h("span", { class: "fs-mark", title: why, "aria-label": why, role: "img" }, icon("unlock")));
  }
  if (!m.mine && m.sender_verified === false) {
    const why = "Sender unverified: it didn't come through your prekeys, so whoever has your identity key could have made it. Expected only right after pairing or linking, or after a week offline.";
    // In words, not only an icon: it's the one that matters most.
    meta.append(h("span", { class: "fs-mark warn-text", title: why, "aria-label": why, role: "img" }, icon("alert"), "Sender unverified"));
  }
  if (m.expires_at) {
    const gone = `Disappears ${untilGone(m.expires_at)}`;
    meta.append(h("span", { class: "timer-mark", role: "img", title: gone, "aria-label": gone, onmouseenter: (e) => { e.currentTarget.title = `Disappears ${untilGone(m.expires_at)}`; } }, icon("timer")));
  }
  el.append(meta);
  return el;
}

function fileCard(m) {
  const f = m.file || { name: "file" };
  const card = h("div", { class: "file" },
    h("div", { class: "ficon" }, icon(f.folder ? "folder" : "file")),
    h("div", { class: "fname", text: f.name, title: f.name }),
    h("div", { class: "fsize", text: f.size != null ? size(f.size) : (f.folder ? "Folder" : "") }),
  );
  if (m.state === "sending" || m.state === "waiting") {
    const bar = h("div", { class: "bar" + (m.state === "waiting" || f.size == null ? " wait" : "") }, h("i"));
    if (m.progress != null && f.size) bar.firstChild.style.width = Math.min(100, (100 * m.progress) / f.size) + "%";
    card.append(bar);
  } else if (f.path && m.state !== "failed") {
    const btns = h("div", { class: "fbtns" });
    if (!f.folder) btns.append(h("button", { class: "btn small", onclick: () => call("open_file", { path: f.path }).catch((e) => toast(e.message, true)) }, icon("open"), "Open"));
    btns.append(h("button", { class: "btn small ghost", text: "Show in folder", onclick: () => call("reveal", { path: f.path }).catch((e) => toast(e.message, true)) }));
    card.append(btns);
  }
  return card;
}

async function attach() {
  const paths = await T.dialog.open({ multiple: true, directory: false });
  if (paths && paths.length) sendFiles(S.open, Array.isArray(paths) ? paths : [paths]);
}

async function sendFiles(id, paths) {
  try { await call("send_files", { conv: id, paths }); }
  catch (e) { toast(e.message, true); }
}

function onMsg({ conv: id, msg, unread }) {
  if (id.startsWith("x:")) {
    const l = S.live.get(id);
    if (!l) return;
    l.msgs = l.msgs || [];
    const i = l.msgs.findIndex((m) => m.id === msg.id);
    if (i >= 0) l.msgs[i] = msg; else l.msgs.push(msg);
    l.last = msg;
  }
  if (S.open === id) {
    if (S.main) {
      const near = S.stuck;
      const where = place(msg, conv(id), true);
      if (where === S.main && (near || msg.mine)) S.main.tl.scrollTop = S.main.tl.scrollHeight;
    }
    if (unread && document.hasFocus()) call("mark_read", { conv: id });
  }
  const c = S.ov && S.ov.convs.find((x) => x.id === id);
  if (c) {
    if (!c.last || msg.at >= c.last.at || c.last.id === msg.id) c.last = msg;
    if (unread && S.open !== id) c.unread = (c.unread || 0) + 1;
    renderRail();
  } else if (id.startsWith("x:")) renderRail();
  else refresh();
}

// Disappearing messages that went: out of the open conversation (drawn
// again without them, keeping the draft and where you'd scrolled to).
function onGone({ conv: id, ids }) {
  if (S.locked) return;
  if (S.open === id && S.main && ids.some((x) => S.msgs.has(x))) {
    const gone = new Set(ids);
    const keep = [...S.msgs.values()].filter((m) => !gone.has(m.id));
    const c = conv(id), tl = S.main.tl, top = tl.scrollTop, root = S.th && S.th.root;
    closeThread(true);
    S.rows.clear(); S.msgs.clear(); S.threads.clear();
    tl.replaceChildren(h("div", { class: "spacer" }), intro(c));
    S.main = { tl, rows: S.rows, last: null };
    for (const m of keep) place(m, c, false);
    tl.style.scrollBehavior = "auto";
    tl.scrollTop = S.stuck ? tl.scrollHeight : top;
    tl.style.scrollBehavior = "";
    if (root && S.msgs.has(root)) openThread(root);
  }
  const c = S.ov && S.ov.convs.find((x) => x.id === id);
  if (c && c.last && ids.includes(c.last.id)) refresh();
}

// ---------------------------------------------------------------- sheets

function sheet(build, opts = {}) {
  const layer = h("div", { class: "layer" });
  const card = h("div", { class: "sheet" + (opts.wide ? " wide" : ""), role: "dialog", "aria-modal": "true", tabindex: "-1" });
  // Enter on the sheet itself (nothing inside focused) presses its main button.
  card.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || e.target !== card) return;
    const b = card.querySelector(".foot .btn.primary, .foot .btn.solid");
    if (b) { e.preventDefault(); b.click(); }
  });
  const close = () => {
    if (layer.classList.contains("closing")) return;
    layer.classList.add("closing");
    document.removeEventListener("keydown", esc);
    window.removeEventListener("resize", fits);
    if (opts.onclose) opts.onclose();
    setTimeout(() => layer.remove(), reduced ? 0 : 200);
  };
  const esc = (e) => { if (e.key === "Escape") close(); };
  document.addEventListener("keydown", esc);
  layer.append(h("div", { class: "backdrop", onclick: close }), card);
  let glide = 0;
  // The footer only gets a backdrop when the sheet is too tall for the window.
  // (Measured from layout, which the stage's entrance transform doesn't affect.)
  const fits = () => {
    const st = card.querySelector(".stage");
    card.classList.toggle("scrolls", !!st && st.offsetTop + st.offsetHeight > card.clientHeight + 1);
  };
  window.addEventListener("resize", fits);
  const api = {
    close,
    card,
    show(...kids) {
      // Between stages the sheet glides to its new height instead of jumping.
      const from = card.childElementCount ? card.offsetHeight : 0;
      clearTimeout(glide);
      card.classList.remove("gliding");
      card.style.height = "";
      card.replaceChildren(
        h("button", { class: "icon-btn x", "aria-label": "Close", onclick: close }, icon("x")),
        h("div", { class: "stage" }, ...kids),
      );
      const to = card.offsetHeight;
      fits();
      if (from && !reduced && Math.abs(to - from) > 2) {
        card.style.height = from + "px";
        card.offsetHeight; // start from the old height
        card.classList.add("gliding");
        card.style.height = to + "px";
        glide = setTimeout(() => { card.classList.remove("gliding"); card.style.height = ""; }, 400);
      }
      const f = opts.focus !== false && [...card.querySelectorAll("input:not([type=hidden]):not([readonly]), textarea")].find((x) => x.offsetParent);
      setTimeout(() => (f || card).focus({ preventScroll: true }), 40);
    },
  };
  document.body.append(layer);
  build(api);
  return api;
}

function errLine(text) {
  return h("div", { class: "err", role: "alert" }, icon("alert"), h("span", { text }));
}

function codeView(code) {
  const parts = code.split("-");
  const el = h("div", { class: "code", "aria-label": code });
  parts.forEach((p, i) => {
    if (i) el.append(h("span", { class: "dash", text: "-", style: `animation-delay:${i * 180 - 90}ms` }));
    el.append(h("span", { class: "w" + (i === 2 ? " v" : ""), text: p, style: `animation-delay:${i * 180}ms` }));
  });
  return el;
}

function safetyView(text) {
  return h("div", { class: "safety", "aria-label": text }, ...String(text).split(/\s+/).map((g) => h("span", { text: g })));
}

function waiting(text) {
  return h("div", { class: "waiting" }, h("span", { class: "dots" }, h("i"), h("i"), h("i")), text);
}

function doneMark() {
  return h("div", { class: "done-mark" }, icon("check"));
}

const OPEN_TEXT = {
  files: ["Send with a code", "Give them this code. They type it in cloak, or run the command below."],
  chat: ["Chat with a code", "Give them this code: the chat starts when they join. Nothing is kept."],
  pair: ["Pair with someone", "Give them this code, then check you both see the same safety number."],
  share: ["Share a port", "Give them this code: the port opens on their own localhost."],
  device: ["Link another device", "Type this code only on your own device: it carries your identity."],
};

const CLI = {
  files: (c) => `cloak receive ${c}`,
  chat: (c) => `cloak chat ${c}`,
  pair: (c) => `cloak pair ${c}`,
  share: (c) => `cloak receive ${c}`,
  device: (c) => `cloak devices link ${c}`,
};

function codeOpen(kind, args = {}) {
  let job = null;
  const done = { value: false };
  sheet((s) => {
    const [title, lede] = OPEN_TEXT[kind];
    s.show(h("h2", { text: title }), h("p", { class: "lede", text: lede }), waiting("Getting a code"));
    call("code_open", { kind, paths: args.paths || null, port: args.port || null }).then((r) => {
      job = r.id;
      const what = args.paths ? h("div", { class: "offer" },
        h("div", { class: "ficon" }, icon("file")),
        h("div", {}, h("b", { text: args.paths[0].split(/[\\/]/).pop() }), h("span", { text: "Ready to send" }))) : null;
      s.show(
        h("h2", { text: title }), h("p", { class: "lede", text: lede }),
        what,
        codeView(r.code),
        h("div", { class: "code-tools" },
          h("button", { class: "btn small", onclick: () => copy(r.code, "the code") }, icon("copy"), "Copy code"),
        ),
        h("div", { class: "cmd", text: CLI[kind](r.code) }),
        waiting("Waiting for them to join"),
      );
      S.jobs.set(job, (ev) => onOpenEvent(s, kind, ev, done, r.code, args));
    }).catch((e) => s.show(h("h2", { text: title }), errLine(e.message)));
  }, { onclose: () => { if (job && !done.value && !S.tray.has(job) && !S.live.has("x:" + job)) call("cancel", { id: job }); } });
}

function onOpenEvent(s, kind, ev, done, code, args) {
  const title = OPEN_TEXT[kind][0];
  if (ev.state === "error") {
    done.value = true;
    s.show(h("h2", { text: title }), errLine(ev.error), h("div", { class: "foot" }, h("button", { class: "btn", text: "Close", onclick: s.close })));
    return;
  }
  if (kind === "files") return transferEvent(s, ev, done, title, args.paths && args.paths[0].split(/[\\/]/).pop());
  if (kind === "chat" && ev.state === "chat") {
    done.value = true;
    startLive(ev.id, ev.conv, `Chat ${code.split("-").slice(1).join(" ")}`);
    s.close();
    return;
  }
  if (kind === "pair") return pairEvent(s, ev, done);
  if (kind === "share") {
    if (ev.state === "sharing") {
      done.value = true;
      trayPut(ev.id, `Sharing port ${ev.port}`, "with whoever has the code");
      toast(`They're connected: port ${ev.port} is shared.`);
      s.close();
    }
    return shareEvent(ev);
  }
  if (kind === "device") {
    if (ev.state === "connected") s.show(h("h2", { text: title }), waiting("Sending your identity and contacts"));
    if (ev.state === "done") {
      done.value = true;
      s.show(doneMark(), h("h2", { text: "Device linked" }),
        h("p", { class: "lede", text: "Both devices are now you: contacts reach you on either, and messages left for you go to both." }),
        h("div", { class: "foot" }, h("button", { class: "btn primary", text: "Done", onclick: s.close })));
      refresh();
    }
  }
}

function transferEvent(s, ev, done, title, name) {
  if (ev.state === "connected") {
    s.show(h("h2", { text: title }),
      name ? h("div", { class: "offer" }, h("div", { class: "ficon" }, icon("file")), h("div", {}, h("b", { text: name }), h("span", { text: "Connected, end-to-end encrypted" }))) : null,
      h("div", { class: "progress" }, h("i")), h("div", { class: "stat" }, h("span", { class: "s-done", text: "Starting" }), h("span", { class: "s-total pct" })));
  }
  if (ev.state === "progress") {
    const bar = s.card.querySelector(".progress i");
    if (!bar) transferEvent(s, { state: "connected" }, done, title, name);
    const b = s.card.querySelector(".progress i");
    const pct = ev.total ? Math.min(100, (100 * ev.done) / ev.total) : 0;
    if (ev.total) b.style.width = pct + "%";
    s.card.querySelector(".s-done").textContent = ev.total ? `${size(ev.done)} of ${size(ev.total)}` : size(ev.done);
    s.card.querySelector(".s-total").textContent = ev.total ? Math.floor(pct) + "%" : "";
  }
  if (ev.state === "done") {
    done.value = true;
    const kids = [doneMark(), h("h2", { text: ev.path ? "Saved" : "Sent" }),
      h("p", { class: "lede", text: ev.path ? ev.path : "They have it, checksum verified." })];
    const foot = h("div", { class: "foot" });
    if (ev.path) {
      foot.append(h("button", { class: "btn ghost", text: "Show in folder", onclick: () => call("reveal", { path: ev.path }) }));
      foot.append(h("button", { class: "btn primary", text: "Open", onclick: () => { call("open_file", { path: ev.path }).catch((e) => toast(e.message, true)); s.close(); } }));
    } else foot.append(h("button", { class: "btn primary", text: "Done", onclick: s.close }));
    s.show(...kids, foot);
  }
}

function pairEvent(s, ev, done) {
  if (ev.state === "connected") s.show(h("h2", { text: "Pair with someone" }), waiting("Swapping keys"));
  if (ev.state !== "paired") return;
  done.value = true;
  const input = h("input", { class: "input", placeholder: "sam", value: ev.known || "", maxlength: 32 });
  const err = h("div");
  const save = async () => {
    try {
      await call("contact_save", { key: ev.key, name: input.value });
      await refresh();
      s.close();
      openConv("c:" + ev.key);
    } catch (e) { err.replaceChildren(errLine(e.message)); }
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") save(); });
  s.show(
    doneMark(),
    h("h2", { text: ev.known ? `That's ${ev.known} again` : "Paired" }),
    h("p", { class: "lede", text: "Check that they see the same safety number. If it differs, someone is in between: don't save." }),
    h("div", { class: "safety-box" }, safetyView(ev.safety),
      h("div", { class: "help" }, icon("shield"), h("span", { text: "Read it out to each other, in person or on a call." }))),
    h("div", { class: "field", style: "margin-top:18px" }, h("label", { text: "What to call them" }), input, err),
    h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Don't save", onclick: s.close }), h("button", { class: "btn primary", text: "Save contact", onclick: save })),
  );
}

function shareEvent(ev) {
  if (ev.state === "connections") {
    const t = S.tray.get(ev.id);
    if (t) trayPut(ev.id, t.title, ev.open === 1 ? "1 connection open" : `${ev.open} connections open`);
  }
  if (ev.state === "refused") toast(`Couldn't reach the shared port: ${ev.error}`, true);
  if (ev.state === "done") { trayDrop(ev.id); toast("The share ended."); }
}

async function join(code) {
  code = code.trim();
  if (!code) return;
  sheet(async (s) => {
    s.show(h("h2", { text: "Joining" }), codeView(code), waiting("Setting up an encrypted session"));
    let r;
    try { r = await call("code_join", { code }); }
    catch (e) {
      s.show(h("h2", { text: "That didn't work" }), errLine(e.message), h("p", { class: "lede", style: "margin-top:12px", text: "Codes work once, while the other side is waiting. Check it with them, or ask for a new one." }),
        h("div", { class: "foot" }, h("button", { class: "btn", text: "Close", onclick: s.close })));
      return;
    }
    const ci = document.getElementById("code-input");
    if (ci) { ci.value = ""; ci.dispatchEvent(new Event("input")); }
    offerView(s, r);
  }, { wide: false });
}

function offerView(s, r) {
  let accepted = false;
  const decline = () => { if (!accepted) call("code_decline", { id: r.id }); s.close(); };
  const accept = async (port) => {
    accepted = true;
    S.jobs.set(r.id, (ev) => acceptEvent(s, r, ev));
    try { await call("code_accept", { id: r.id, port: port || null }); }
    catch (e) { s.show(h("h2", { text: "That didn't work" }), errLine(e.message)); }
  };
  const foot = (label, fn, danger) => h("div", { class: "foot" },
    h("button", { class: "btn ghost", text: "Decline", onclick: decline }),
    h("button", { class: "btn " + (danger ? "danger solid" : "primary"), text: label, onclick: fn }));
  if (r.what === "file" || r.what === "folder" || r.what === "stream") {
    s.show(h("h2", { text: r.what === "folder" ? "They're sending a folder" : "They're sending a file" }),
      h("div", { class: "offer" }, h("div", { class: "ficon" }, icon(r.what === "folder" ? "folder" : "file")),
        h("div", {}, h("b", { text: r.name || "Text" }), h("span", { text: r.size != null ? size(r.size) : "" }))),
      h("p", { class: "lede", style: "margin-top:12px", text: `It goes to ${S.ov ? S.ov.downloads : "your downloads"}.` }),
      foot("Save", () => accept()));
  } else if (r.what === "chat") {
    s.show(h("h2", { text: "Join the chat?" }), h("p", { class: "lede", text: "A live chat, end-to-end encrypted. Nothing from it is kept." }), foot("Join chat", () => accept()));
  } else if (r.what === "pair") {
    s.show(h("h2", { text: "Pair with them?" }), h("p", { class: "lede", text: "You'll swap keys, then you can message each other any time, even when one of you is offline." }), foot("Pair", () => accept()));
  } else if (r.what === "share") {
    const input = h("input", { class: "input", value: r.name, inputmode: "numeric" });
    s.show(h("h2", { text: `They're sharing port ${r.name}` }),
      h("p", { class: "lede", text: "It opens on your own computer, reachable only from here." }),
      h("div", { class: "field" }, h("label", { text: "Port on this computer" }), input),
      foot("Open it", () => accept(parseInt(input.value, 10) || 0)));
  } else if (r.what === "device") {
    s.show(h("h2", { text: "Become their identity?" }),
      h("p", { class: "lede", text: "This device takes over the identity and contacts of the device that made the code. Its own identity, contacts and history here are replaced." }),
      foot("Replace this device's identity", () => accept(), true));
  } else {
    s.show(h("h2", { text: "Nothing to take" }), h("p", { class: "lede", text: "That code is for something this app can't open." }),
      h("div", { class: "foot" }, h("button", { class: "btn", text: "Close", onclick: decline })));
  }
}

function acceptEvent(s, r, ev) {
  if (ev.state === "error") {
    s.show(h("h2", { text: "That didn't work" }), errLine(ev.error), h("div", { class: "foot" }, h("button", { class: "btn", text: "Close", onclick: s.close })));
    return;
  }
  if (["file", "folder", "stream"].includes(r.what)) return transferEvent(s, ev, {}, "Receiving", r.name);
  if (r.what === "chat" && ev.state === "chat") { startLive(ev.id, ev.conv, "Chat on a code"); s.close(); }
  if (r.what === "pair") pairEvent(s, ev, {});
  if (r.what === "share") {
    if (ev.state === "visiting") {
      const url = `http://localhost:${ev.port}`;
      trayPut(ev.id, `Port ${ev.port} from a code`, url);
      s.show(doneMark(), h("h2", { text: "It's open here" }),
        h("p", { class: "lede", text: "Reach their port at:" }), h("div", { class: "cmd", text: url }),
        h("div", { class: "foot" }, h("button", { class: "btn", onclick: () => copy(url, "the address") }, icon("copy"), "Copy"), h("button", { class: "btn primary", text: "Done", onclick: s.close })));
    }
    shareEvent(ev);
  }
  if (r.what === "device" && ev.state === "done") {
    s.show(doneMark(), h("h2", { text: "This device is linked" }), h("p", { class: "lede", text: "Your identity and contacts are here now." }),
      h("div", { class: "foot" }, h("button", { class: "btn primary", text: "Done", onclick: () => { s.close(); refresh().then(home); } })));
  }
}

function startLive(job, id, name) {
  S.live.set(id, { name, job, msgs: [], last: null, ended: false });
  openConv(id);
}

function endLive(id) {
  const l = S.live.get(id);
  if (!l || l.ended) return;
  l.ended = true;
  if (S.open === id) openConv(id);
}

// ---------------------------------------------------------------- group + contact sheets

function contactChips(selected, exclude = [], onchange) {
  const box = h("div", { class: "chips" });
  for (const c of contacts()) {
    if (exclude.includes(c.key)) continue;
    const chip = h("button", { class: "chip", "aria-pressed": selected.has(c.name) ? "true" : "false" }, avatar(c), c.name, icon("check", "tick"));
    chip.addEventListener("click", () => {
      if (selected.has(c.name)) selected.delete(c.name); else selected.add(c.name);
      chip.setAttribute("aria-pressed", selected.has(c.name) ? "true" : "false");
      if (onchange) onchange(selected);
    });
    box.append(chip);
  }
  return box;
}

function newGroup() {
  if (!contacts().length) { toast("Pair with someone first: groups are made of your contacts."); return; }
  sheet((s) => {
    const chosen = new Set();
    const name = h("input", { class: "input", placeholder: "team", maxlength: 32 });
    const err = h("div");
    const create = async (e) => {
      const b = e.currentTarget; b.disabled = true;
      try {
        const id = await call("group_new", { name: name.value, members: [...chosen] });
        await refresh(); s.close(); openConv(id);
      } catch (x) { err.replaceChildren(errLine(x.message)); b.disabled = false; }
    };
    s.show(h("h2", { text: "New group" }),
      h("p", { class: "lede", text: "Messages, files and chat with several contacts at once. They'll see it next time they're online." }),
      h("div", { class: "field" }, h("label", { text: "Name" }), name),
      h("div", { class: "field" }, h("label", { text: "Members" }), contactChips(chosen)),
      err,
      h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Cancel", onclick: s.close }), h("button", { class: "btn primary", text: "Create group", onclick: create })));
  });
}

function groupSheet(c) {
  sheet((s) => {
    const render = () => {
      const g = conv(c.id) || c;
      const list = h("div", { class: "list" }, ...g.members.map((m) => h("div", { class: "li" },
        avatar({ name: m.name, key: m.key }, "sm"),
        h("div", { class: "txt" }, h("b", { text: m.me ? "You" : m.name }),
          m.me ? null : m.verified ? h("span", { class: "ok" }, icon("shield"), "Paired with you") : h("span", { class: "warn", text: "Not paired with you: added by someone else" })),
        m.me ? h("span", { class: "tag", text: "This device" }) : h("button", { class: "btn small ghost danger ghost-act", text: "Remove", "aria-label": `Remove ${m.name}`, onclick: async (e) => {
          e.currentTarget.disabled = true;
          try { await call("group_remove", { group: g.name, keys: [m.key] }); await refresh(); render(); toast(`Removed ${m.name}. The group has new keys.`); }
          catch (x) { toast(x.message, true); }
        } }))));
      const chosen = new Set();
      const add = h("button", { class: "btn small", text: "Add", disabled: true, onclick: async () => {
        if (!chosen.size) return;
        try { await call("group_add", { group: g.name, members: [...chosen] }); await refresh(); render(); }
        catch (x) { toast(x.message, true); }
      } });
      const addBox = contactChips(chosen, g.members.map((m) => m.key), (sel) => { add.disabled = !sel.size; });
      s.show(h("h2", { text: "@" + g.name }),
        h("p", { class: "lede", text: `${g.members.length} members. Anyone not paired with you was introduced by whoever added them.` }),
        list,
        addBox.childElementCount ? h("div", { class: "field" }, h("label", { text: "Add contacts" }), (addBox.append(add), addBox)) : null,
        h("div", { class: "foot" },
          h("button", { class: "btn ghost danger left", text: "Leave group", onclick: async () => {
            if (!confirm(`Leave @${g.name}? You'll stop getting its messages.`)) return;
            try { await call("group_leave", { group: g.name }); s.close(); await refresh(); home(); }
            catch (x) { toast(x.message, true); }
          } }),
          h("button", { class: "btn primary", text: "Done", onclick: s.close })));
    };
    render();
  });
}

function contactSheet(c) {
  sheet((s) => {
    const name = h("input", { class: "input", value: c.name, maxlength: 32 });
    const err = h("div");
    s.show(
      h("div", { class: "head-row" }, avatar(c, "lg"), h("div", {}, h("h2", { text: c.name }), h("div", { class: "help", text: "Paired contact, end-to-end encrypted" }))),
      h("div", { class: "field" }, h("label", { text: "Safety number" }),
        h("div", { class: "safety-box" }, safetyView(c.safety),
          h("div", { class: "help" }, icon("shield"), h("span", { text: "The same on both sides if nobody is in between. Compare it in person or on a call." })))),
      h("div", { class: "field" }, h("label", { text: "Name" }), name, err),
      h("div", { class: "field" }, h("label", { text: "Their shared port" }),
        h("div", {}, h("button", { class: "btn small", onclick: async () => {
          try {
            const id = await call("share_visit", { name: c.name, port: null });
            trayPut(id, `Waiting for ${c.name}'s port`, "until they share one", true);
            S.jobs.set(id, (ev) => {
              if (ev.state === "visiting") { trayPut(id, `${c.name}'s port`, `http://localhost:${ev.port}`); toast(`Open http://localhost:${ev.port}`); }
              if (ev.state === "error") { trayDrop(id); toast(ev.error, true); }
              shareEvent(ev);
            });
            s.close();
          } catch (x) { toast(x.message, true); }
        } }, icon("port"), "Connect to it")),
        h("div", { class: "help", text: `When ${c.name} shares a port with you, this opens it on your localhost.` })),
      h("div", { class: "foot" },
        h("button", { class: "btn ghost danger left", text: "Remove contact", onclick: async () => {
          if (!confirm(`Remove ${c.name}? You'd need to pair again to message them.`)) return;
          await call("contact_remove", { key: c.key }); s.close(); await refresh(); home();
        } }),
        h("button", { class: "btn primary", text: "Save", onclick: async () => {
          try { await call("contact_save", { key: c.key, name: name.value }); await refresh(); s.close(); openConv(c.id); }
          catch (x) { err.replaceChildren(errLine(x.message)); }
        } })));
  });
}

const TIMERS = [0, 300, 3600, 86400, 604800, 2419200];

function timerSheet(c) {
  sheet((s) => {
    const now = (conv(c.id) || c).timer || 0;
    const choices = TIMERS.includes(now) ? TIMERS : [...TIMERS, now].sort((a, b) => a - b);
    const err = h("div");
    const pick = async (secs, btn) => {
      if (secs === now) { s.close(); return; }
      btn.disabled = true;
      try { await call("set_timer", { conv: c.id, secs }); s.close(); await refresh(); }
      catch (x) { err.replaceChildren(errLine(x.message)); btn.disabled = false; await refresh(); }
    };
    const who = c.kind === "group" ? "everyone in @" + c.name : c.name;
    s.show(h("h2", { text: "Disappearing messages" }),
      h("p", { class: "lede", text: `New messages in this conversation are deleted from your history and ${c.kind === "group" ? "the members'" : `${c.name}'s`} this long after they're sent. Changing it tells ${who}.` }),
      h("div", { class: "list choices", role: "radiogroup", "aria-label": "Delete messages after" }, ...choices.map((secs) => {
        const b = h("button", { class: "li", role: "radio", "aria-checked": secs === now ? "true" : "false" },
          h("div", { class: "txt" }, h("b", { text: secs ? lasting(secs) : "Off" })),
          icon("check", "tick"));
        b.addEventListener("click", () => pick(secs, b));
        return b;
      })),
      err,
      h("div", { class: "help", text: "Files you received stay where they were saved: only the message goes from the conversation. It's a courtesy between people who trust each other: anyone can copy a message or take a screenshot before it goes." }),
      h("div", { class: "foot" }, h("button", { class: "btn primary", text: "Done", onclick: s.close })));
  });
}

// ---------------------------------------------------------------- share, seal, devices, settings

function segmented(options, value, onchange) {
  const seg = h("div", { class: "seg", role: "tablist" });
  const pill = h("i", { class: "seg-pill" });
  seg.append(pill);
  const place = () => {
    const on = seg.querySelector('[aria-selected="true"]');
    if (on) { pill.style.left = on.offsetLeft + "px"; pill.style.width = on.offsetWidth + "px"; }
  };
  for (const [v, label] of options) {
    seg.append(h("button", { role: "tab", "aria-selected": v === value ? "true" : "false", text: label, onclick: (e) => {
      seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-selected", "false"));
      e.currentTarget.setAttribute("aria-selected", "true");
      place(); onchange(v);
    } }));
  }
  requestAnimationFrame(place);
  return seg;
}

function shareSheet(to) {
  sheet((s) => {
    let mode = typeof to === "string" ? "contact" : "code";
    const port = h("input", { class: "input", placeholder: "3000", inputmode: "numeric" });
    const sel = new Set(typeof to === "string" ? [to] : []);
    const body = h("div");
    const draw = () => body.replaceChildren(mode === "contact"
      ? h("div", { class: "field" }, h("label", { text: "With" }), contactChips(sel), h("div", { class: "help", style: "margin-top:4px" }, ...withCode("They open it in cloak, or with `cloak receive --from` you. It keeps running so they can come back.")))
      : h("p", { class: "help", text: "You'll get a code to give them. Anyone with it can reach this one port, nothing else." }));
    const go = async () => {
      if (!port.value.trim()) { port.focus(); return; }
      if (mode === "code") { s.close(); codeOpen("share", { port: port.value.trim() }); return; }
      if (sel.size !== 1) { toast("Choose one contact."); return; }
      const name = [...sel][0];
      try {
        const id = await call("share_to", { name, port: port.value.trim() });
        trayPut(id, `Sharing port ${port.value.trim()}`, `waiting for ${name}`, true);
        S.jobs.set(id, (ev) => {
          if (ev.state === "waiting") trayPut(id, `Sharing port ${ev.port}`, `waiting for ${ev.to}`, true);
          if (ev.state === "sharing") trayPut(id, `Sharing port ${ev.port}`, `with ${ev.to}`);
          if (ev.state === "error") { trayDrop(id); toast(ev.error, true); }
          shareEvent(ev);
        });
        s.close();
      } catch (x) { toast(x.message, true); }
    };
    port.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    draw();
    s.show(h("h2", { text: "Share a port" }),
      h("p", { class: "lede", text: "Show someone your dev server, or let them into SSH, without opening it to the internet. It appears on their own localhost." }),
      h("div", { class: "field" }, h("label", { text: "Port, or host:port on your network" }), port),
      contacts().length ? segmented([["code", "With a code"], ["contact", "With a contact"]], mode, (v) => { mode = v; draw(); }) : null,
      body,
      h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Cancel", onclick: s.close }), h("button", { class: "btn primary", text: "Share", onclick: go })));
  });
}

function sealSheet() {
  sheet((s) => {
    let tab = "seal", mode = contacts().length ? "people" : "pass";
    let files = [];
    const chosen = new Set();
    let me = true;
    const body = h("div");
    const pickList = h("div", { class: "files-picked" });
    const showFiles = () => pickList.replaceChildren(...files.map((f) => h("div", { text: f.split(/[\\/]/).pop(), title: f })));
    const zone = (label, multiple) => h("button", { class: "drop-zone", style: "width:100%", onclick: async () => {
      const p = await T.dialog.open({ multiple, directory: false });
      if (!p) return;
      files = Array.isArray(p) ? p : [p];
      showFiles();
    } }, icon("upload"), h("div", { text: label }));
    const result = (paths, verb) => {
      s.show(doneMark(), h("h2", { text: verb }),
        h("div", { class: "files-picked" }, ...paths.map((p) => h("div", { text: p, title: p }))),
        h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Show in folder", onclick: () => call("reveal", { path: paths[0] }) }), h("button", { class: "btn primary", text: "Done", onclick: s.close })));
    };
    const drawSeal = () => {
      const meChip = h("button", { class: "chip", "aria-pressed": me ? "true" : "false" }, avatar({ name: "me", key: S.ov.me.key }), "Me", icon("check", "tick"));
      meChip.addEventListener("click", () => { me = !me; meChip.setAttribute("aria-pressed", me ? "true" : "false"); });
      const pass = h("input", { class: "input", type: "password", placeholder: "A long passphrase", autocomplete: "new-password" });
      const who = h("div");
      const drawWho = () => who.replaceChildren(mode === "people"
        ? h("div", { class: "field" }, h("label", { text: "Who can open it" }), h("div", { class: "chips" }, meChip, ...contactChips(chosen).children))
        : h("div", { class: "field" }, h("label", { text: "Passphrase" }), pass, h("div", { class: "help", text: "Anyone with the passphrase can open it. Tell them some other way than the file." })));
      drawWho();
      const err = h("div");
      body.replaceChildren(zone("Choose files to seal", true), pickList,
        contacts().length ? segmented([["people", "For people"], ["pass", "With a passphrase"]], mode, (v) => { mode = v; drawWho(); }) : null,
        who, err,
        h("div", { class: "foot" }, h("button", { class: "btn primary", text: "Seal", onclick: async () => {
          if (!files.length) { err.replaceChildren(errLine("Choose a file first.")); return; }
          try {
            const out = await call("seal", { paths: files, to: mode === "people" ? [...chosen] : [], me: mode === "people" && me, passphrase: mode === "pass" ? pass.value : null });
            result(out, "Sealed");
          } catch (x) { err.replaceChildren(errLine(x.message)); }
        } })));
    };
    const drawOpen = () => {
      const pass = h("input", { class: "input", type: "password", placeholder: "Passphrase" });
      const passField = h("div", { class: "field hidden" }, h("label", { text: "This one needs its passphrase" }), pass);
      const err = h("div");
      const go = async () => {
        if (!files.length) { err.replaceChildren(errLine("Choose a sealed file first.")); return; }
        try { result([await call("unseal", { path: files[0], passphrase: pass.value || null })], "Opened"); }
        catch (x) {
          if (x.message === "passphrase") { passField.classList.remove("hidden"); pass.focus(); err.replaceChildren(); }
          else err.replaceChildren(errLine(x.message));
        }
      };
      pass.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      body.replaceChildren(zone("Choose a .age file", false), pickList, passField, err,
        h("div", { class: "foot" }, h("button", { class: "btn primary", text: "Open", onclick: go })));
    };
    const draw = () => { files = []; showFiles(); tab === "seal" ? drawSeal() : drawOpen(); };
    draw();
    s.show(h("h2", { text: "Seal a file" }),
      h("p", { class: "lede", text: "For email, a USB stick or a shared folder. Sealed files are standard age files." }),
      segmented([["seal", "Seal"], ["open", "Open a sealed file"]], tab, (v) => { tab = v; draw(); }),
      body);
  }, { wide: true });
}

function devicesSheet() {
  sheet(async (s) => {
    const code = h("input", { class: "input", placeholder: "7-otter-tulip" });
    let devices = [];
    try { devices = await call("devices"); } catch (x) { toast(x.message, true); }
    const list = h("div", { class: "list" });
    const draw = () => list.replaceChildren(...devices.map((d) => h("div", { class: "li" },
      icon("devices"),
      h("div", { class: "txt" }, h("b", { text: d.id }),
        h("span", { text: d.this ? "This device" : `Last seen ${when(d.seen)}` })),
      d.this ? h("span", { class: "tag", text: "This device" }) : h("button", { class: "btn small ghost danger ghost-act", text: "Unlink", "aria-label": `Unlink ${d.id}`, onclick: async (e) => {
        e.currentTarget.disabled = true;
        try {
          await call("device_remove", { id: d.id });
          devices = devices.filter((x) => x.id !== d.id);
          draw();
          toast("Unlinked: your contacts stop sending to it. It still has your identity key: if it's lost or stolen, start a new identity.");
        } catch (x) { toast(x.message, true); }
      } }))));
    draw();
    s.show(h("h2", { text: "Your devices" }),
      h("p", { class: "lede", text: S.ov.me.linked
        ? "This identity is linked: messages left for you go to every device, and each shows them once."
        : "Be you on another computer too: same identity, same contacts." }),
      devices.length > 1 ? list : null,
      h("div", { class: "field" }, h("label", { text: "Link another device to this one" }),
        h("div", {}, h("button", { class: "btn", onclick: () => { s.close(); codeOpen("device"); } }, icon("devices"), "Get a code")),
        h("div", { class: "help", text: "Then type that code in cloak on the other device." })),
      h("div", { class: "field" }, h("label", { text: "Or make this device one of yours" }), code,
        h("div", { class: "help", text: "Type the code from your other device. This device's own identity and contacts are replaced." })),
      h("div", { class: "foot" }, h("button", { class: "btn primary", text: "Use code", onclick: () => { s.close(); join(code.value); } })));
  });
}

function caution(...lines) {
  return h("div", { class: "caution", role: "note" }, icon("alert"), h("div", {}, ...lines.map((t) => h("p", { text: t }))));
}

function backupSheet() {
  sheet((s) => {
    const pass = h("input", { class: "input", type: "password", placeholder: "A long passphrase", autocomplete: "new-password" });
    const again = h("input", { class: "input", type: "password", placeholder: "The same again", autocomplete: "new-password" });
    const err = h("div");
    const b = h("button", { class: "btn primary", text: "Choose where to save", onclick: () => go() });
    const go = async () => {
      if (b.disabled) return;
      if (pass.value.length < 10) { err.replaceChildren(errLine("Use a passphrase of at least 10 characters: anyone with the file can try to guess it.")); pass.focus(); return; }
      if (pass.value !== again.value) { err.replaceChildren(errLine("The two passphrases don't match.")); again.focus(); return; }
      err.replaceChildren();
      const path = await T.dialog.save({ defaultPath: "cloak-backup.age", filters: [{ name: "cloak backup", extensions: ["age"] }] });
      if (!path) return;
      b.disabled = true;
      try {
        const r = await call("backup_write", { path, passphrase: pass.value });
        const n = (k, one, many) => `${r[k]} ${r[k] === 1 ? one : many}`;
        s.show(doneMark(), h("h2", { text: "Backed up" }),
          h("p", { class: "lede", text: `Your identity, ${n("contacts", "contact", "contacts")} and ${n("groups", "group", "groups")}. Keep the file as safe as this computer, and the passphrase somewhere else.` }),
          h("div", { class: "files-picked" }, h("div", { text: path, title: path })),
          h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Show in folder", onclick: () => call("reveal", { path }) }), h("button", { class: "btn primary", text: "Done", onclick: s.close })));
      } catch (x) { err.replaceChildren(errLine(x.message)); b.disabled = false; }
    };
    again.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    s.show(h("h2", { text: "Back up identity and contacts" }),
      h("p", { class: "lede", text: "Your identity, contacts, groups and disappearing-message settings in one file, encrypted with a passphrase. Message history isn't in it." }),
      caution("Anyone with the file and the passphrase can read your messages as you, and send as you.",
        "Restore it only to replace this computer. Restoring the same identity on two computers that are both in use makes them share keys, and messages go missing on one or the other: for a second computer, link it under Your devices instead."),
      h("div", { class: "field" }, h("label", { text: "Passphrase" }), pass),
      h("div", { class: "field" }, h("label", { text: "Passphrase again" }), again,
        h("div", { class: "help", text: "Without it the backup can't be opened, by you either." })),
      err,
      h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Cancel", onclick: s.close }), b));
  });
}

function restoreSheet() {
  sheet((s) => {
    let file = null;
    const pickList = h("div", { class: "files-picked" });
    const zone = h("button", { class: "drop-zone", style: "width:100%", onclick: async () => {
      const p = await T.dialog.open({ multiple: false, directory: false, filters: [{ name: "cloak backup", extensions: ["age"] }, { name: "Any file", extensions: ["*"] }] });
      if (!p) return;
      file = Array.isArray(p) ? p[0] : p;
      pickList.replaceChildren(h("div", { text: file.split(/[\\/]/).pop(), title: file }));
    } }, icon("upload"), h("div", { text: "Choose the backup file" }));
    const pass = h("input", { class: "input", type: "password", placeholder: "Its passphrase", autocomplete: "current-password" });
    const err = h("div");
    const restore = async (b) => {
      b.disabled = true;
      try {
        const r = await call("backup_restore", { path: file, passphrase: pass.value, replace: true });
        s.close();
        await refresh();
        home();
        toast(`Restored: ${r.contacts} ${r.contacts === 1 ? "contact" : "contacts"}, ${r.groups} ${r.groups === 1 ? "group" : "groups"}.`);
      } catch (x) { b.disabled = false; ask(x.message); }
    };
    // There's always an identity here: say what replacing it means first.
    const ask = (problem) => s.show(h("h2", { text: "Replace this device's identity?" }),
      h("p", { class: "lede", text: "The backup's identity, contacts and groups take the place of the ones here." }),
      caution("The identity on this device now is lost for good, unless it's in a backup of its own. If it's another identity than the backup's, this device's message history goes too.",
        "If the backup's identity is still in use on another computer, the two will share keys and messages go missing on one or the other: link this device to it under Your devices instead."),
      problem ? errLine(problem) : null,
      h("div", { class: "foot" },
        h("button", { class: "btn ghost", text: "Back", onclick: draw }),
        h("button", { class: "btn danger solid", text: "Replace and restore", onclick: (e) => restore(e.currentTarget) })));
    const next = () => {
      if (!file) { err.replaceChildren(errLine("Choose the backup file first.")); return; }
      if (!pass.value) { err.replaceChildren(errLine("Type its passphrase.")); pass.focus(); return; }
      ask(null);
    };
    pass.addEventListener("keydown", (e) => { if (e.key === "Enter") next(); });
    function draw() {
      s.show(h("h2", { text: "Restore from a backup" }),
        h("p", { class: "lede", text: "Your identity, contacts and groups from a backup file, on this device." }),
        zone, pickList,
        h("div", { class: "field" }, h("label", { text: "Passphrase" }), pass),
        err,
        h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Cancel", onclick: s.close }), h("button", { class: "btn primary", text: "Continue", onclick: next })));
    }
    draw();
  });
}

// ---------------------------------------------------------------- lock and wipe

// The quick wipe: Ctrl+Shift+Delete (⌘⇧⌫ on a Mac), here and on the unlock screen.
function wipeKey(e) {
  if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === "Delete" || e.key === "Backspace")) {
    e.preventDefault();
    if (!document.querySelector(".sheet.wipe")) wipeSheet();
  }
}

function unlockScreen() {
  const pass = h("input", { class: "input", type: "password", autocomplete: "current-password", "aria-label": "Passphrase", placeholder: "Passphrase" });
  const err = h("div");
  const btn = h("button", { class: "btn primary", text: "Unlock" });
  const go = async () => {
    if (!pass.value) return;
    btn.disabled = true;
    err.replaceChildren();
    try { await call("vault_unlock", { passphrase: pass.value }); location.reload(); }
    catch (x) { err.replaceChildren(errLine(x.message)); btn.disabled = false; pass.select(); }
  };
  btn.addEventListener("click", go);
  pass.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  document.addEventListener("keydown", wipeKey);
  document.getElementById("app").replaceChildren(h("div", { class: "unlock" },
    h("img", { src: "logo.svg", alt: "", class: "mark" }),
    h("h2", { text: "cloak is locked" }),
    h("p", { class: "lede", text: "Your passphrase opens your identity, contacts and history." }),
    pass, err, btn));
  pass.focus();
}

function lockSheet(kind) {
  sheet((s) => {
    const field = (label, auto) => h("input", { class: "input", type: "password", "aria-label": label, placeholder: label, autocomplete: auto });
    const real = field(kind === "duress" || kind === "duress-off" ? "Your passphrase (the real one)" : "Your passphrase", "current-password");
    const neu = field(kind === "duress" ? "Duress passphrase" : "New passphrase", "new-password");
    const again = field("The same again", "new-password");
    const err = h("div");
    const go = async () => {
      err.replaceChildren();
      const fresh = kind === "lock" || kind === "duress";
      if (fresh && neu.value !== again.value) { err.replaceChildren(errLine("The two don't match.")); return; }
      try {
        if (kind === "lock") await call("vault_lock", { on: true, passphrase: neu.value });
        else if (kind === "off") await call("vault_lock", { on: false, passphrase: real.value });
        else await call("vault_duress", { passphrase: real.value, duress: kind === "duress" ? neu.value : null });
        s.close();
        lockState();
        toast({ lock: "Locked: cloak asks for your passphrase when it starts", off: "The passphrase is off", duress: "Duress passphrase set", "duress-off": "No duress passphrase now" }[kind]);
      } catch (x) { err.replaceChildren(errLine(x.message)); }
    };
    const title = { lock: "Lock with a passphrase", off: "Remove the passphrase", duress: "Duress passphrase", "duress-off": "Remove the duress passphrase" }[kind];
    const lede = {
      lock: [h("p", { class: "lede", text: "cloak then asks for it when it starts, and so do the cloak commands. Its key leaves your system's keychain. Without the passphrase nothing opens: there's no way back." })],
      off: [h("p", { class: "lede", text: "The key goes back to your system's keychain, and cloak opens without asking." })],
      duress: [caution("Entered instead of your passphrase, here or in a cloak command, it opens an empty cloak after destroying everything in this one, for good: your identity, contacts, VPN credentials and history. Nothing on screen tells the difference.",
        "Use it only when made to unlock. It must be quite unlike your passphrase, so a typo never wipes anything. It can't hide that cloak is installed, or touch copies made before.")],
      "duress-off": [h("p", { class: "lede", text: "Only your passphrase opens cloak then." })],
    }[kind];
    const fields = {
      lock: [neu, again], off: [real], duress: [real, neu, again], "duress-off": [real],
    }[kind];
    fields[fields.length - 1].addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    s.show(h("h2", { text: title }), ...lede,
      ...fields.map((f) => h("div", { class: "field" }, f)), err,
      h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Cancel", onclick: s.close }),
        h("button", { class: "btn primary", text: kind.endsWith("off") ? "Remove" : "Save", onclick: go })));
  });
}

// ---------------------------------------------------------------- idle lock

const MAC = /Mac/.test(navigator.platform || navigator.userAgent);

// Input in the window, told to the app at most every 10 seconds: it locks
// after the minutes set without any.
let lastTouch = 0;
function touched() {
  if (S.locked) return;
  const now = Date.now();
  if (now - lastTouch < 10000) return;
  lastTouch = now;
  call("idle_touch").catch(() => {});
}

function lockNow() {
  call("lock_now").catch((x) => toast(x.message, true));
}

// Whether the app can lock (a passphrase is set): the Lock now button.
async function lockState() {
  const info = await call("lock_info").catch(() => null);
  S.lockable = !!(info && info.lockable);
  const b = document.getElementById("lock-btn");
  if (b) b.hidden = !S.lockable;
  return info;
}

function idleRow(st, save) {
  const chips = h("div", { class: "chips idle-chips" });
  const draw = () => chips.replaceChildren(...[0, 1, 5, 15, 60].map((m) => h("button", {
    class: "chip", "aria-pressed": st.idle_lock === m ? "true" : "false",
    text: m === 0 ? "Off" : m === 60 ? "1 hour" : `${m} min`,
    onclick: () => { st.idle_lock = m; draw(); save(); },
  })));
  draw();
  return h("div", { class: "switch idle-row" }, h("div", { class: "txt" },
    h("b", { text: "Lock when idle" }),
    h("span", { text: "After this long without input, cloak forgets the key and shows only the lock. It also locks when your computer sleeps or its screen locks. Live chats go on; what they bring waits, encrypted, until you unlock." }),
    chips));
}

function captureRow(st, save) {
  const t = h("button", { class: "toggle", role: "switch", "aria-checked": "false", "aria-label": "Hide cloak from screen capture" });
  const text = h("span");
  const row = h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: "Hide cloak from screen capture" }), text), t);
  call("lock_info").then((info) => {
    const on = () => (st.capture_protect === null || st.capture_protect === undefined ? info.capture : st.capture_protect);
    t.setAttribute("aria-checked", info.capture_supported && on() ? "true" : "false");
    if (!info.capture_supported) {
      t.disabled = true;
      text.textContent = "Not possible on Linux: the system has no way for an app to keep its window out of screenshots, screen recording or screen sharing, so any program on your desktop can capture cloak's window.";
      return;
    }
    text.textContent = "Screenshots, screen recordings and screen sharing show an empty window instead of cloak. On by default when a passphrase locks cloak. It can't stop a camera, or malware in full control of your computer.";
    t.addEventListener("click", () => {
      st.capture_protect = !on();
      t.setAttribute("aria-checked", st.capture_protect ? "true" : "false");
      save();
    });
  }).catch(() => { t.disabled = true; });
  return row;
}

// Locked (idle, the system's lock or sleep, or Lock now): nothing of the
// conversations stays on screen or in the page, only the lock and a count
// of new messages.
function lockView(count) {
  if (S.locked) { lockCount(count); return; }
  S.locked = true;
  document.querySelectorAll(".layer, .lightbox").forEach((e) => e.remove());
  document.getElementById("toasts").replaceChildren();
  S.open = null; S.main = null; S.th = null; S.ov = null; S.found = null; S.filter = "";
  S.rows.clear(); S.msgs.clear(); S.threads.clear(); S.badges.clear();
  for (const l of S.live.values()) { l.msgs = []; l.last = null; }
  document.getElementById("search").value = "";
  document.getElementById("main").replaceChildren();
  document.getElementById("convs").replaceChildren(document.getElementById("pill"));
  document.getElementById("jobs").replaceChildren();
  S.trayEls.clear();
  document.body.classList.add("locked");
  const pass = h("input", { class: "input", type: "password", autocomplete: "current-password", "aria-label": "Passphrase", placeholder: "Passphrase" });
  const err = h("div");
  const btn = h("button", { class: "btn primary", text: "Unlock" });
  const go = async () => {
    if (!pass.value) return;
    btn.disabled = true;
    err.replaceChildren();
    try {
      const r = await call("vault_unlock", { passphrase: pass.value });
      pass.value = "";
      if (r && r.fresh) { location.reload(); return; }
      await unlockView();
    } catch (x) { err.replaceChildren(errLine(x.message)); btn.disabled = false; pass.select(); }
  };
  btn.addEventListener("click", go);
  pass.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  const view = h("div", { class: "unlock locked-view", id: "locked-view", role: "dialog", "aria-modal": "true", "aria-label": "cloak is locked" },
    h("img", { src: "logo.svg", alt: "", class: "mark" }),
    h("h2", { text: "cloak is locked" }),
    h("p", { class: "lede", text: "Your passphrase opens it again." }),
    h("p", { class: "lede quiet", id: "locked-count", "aria-live": "polite" }),
    pass, err, btn);
  document.body.append(view);
  lockCount(count);
  pass.focus();
}

function lockCount(count) {
  const c = document.getElementById("locked-count");
  if (c) c.textContent = count ? `${count} new message${count === 1 ? "" : "s"} waiting` : "";
}

async function unlockView() {
  S.locked = false;
  document.getElementById("locked-view")?.remove();
  document.body.classList.remove("locked");
  for (const [id, l] of S.live) {
    l.msgs = await call("history", { conv: id }).catch(() => []);
    l.last = l.msgs.length ? l.msgs[l.msgs.length - 1] : null;
  }
  lastTouch = 0;
  touched();
  await refresh();
  home();
  renderTray();
}

function wipeSheet() {
  sheet((s) => {
    s.card.classList.add("wipe");
    const typed = h("input", { class: "input", "aria-label": "Type wipe", placeholder: "wipe", spellcheck: "false", autocomplete: "off" });
    const err = h("div");
    const btn = h("button", { class: "btn solid danger", text: "Wipe now", disabled: true });
    typed.addEventListener("input", () => { btn.disabled = typed.value.trim().toLowerCase() !== "wipe"; });
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const r = await call("vault_wipe");
        s.show(h("h2", { text: "Wiped" }),
          h("p", { class: "lede", text: `${r.files} file${r.files === 1 ? "" : "s"} destroyed. cloak quits now.` }),
          r.kill_switch ? caution("The system VPN's kill switch is on. The VPN goes on until it stops; then it can't start again, and nothing reaches the internet until you turn the kill switch off: sudo cloak down (in an Administrator terminal on Windows: cloak down).") : null);
      } catch (x) { err.replaceChildren(errLine(x.message)); }
    });
    s.show(h("h2", { text: "Wipe everything now" }),
      caution("This destroys your identity, contacts, groups, VPN credentials and message history on this computer, for good. Only a backup you made brings your identity and contacts back.",
        "cloak quits afterwards. If the system VPN is running it goes on until it stops; then its kill switch, if on, holds the internet until you turn it off (sudo cloak down), which needs nothing that was wiped."),
      h("div", { class: "field" }, h("label", { text: "Type wipe to go ahead" }), typed), err,
      h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Cancel", onclick: s.close }), btn));
  });
}

function lockPanel(st, save) {
  const box = h("div", { class: "panel" });
  const coverage = h("div", { class: "coverage" });
  call("vault_state").then((v) => {
    const row = (title, text, ...buttons) => h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: title }), h("span", { text })), h("div", { style: "display:flex;gap:8px" }, ...buttons));
    const b = (text, fn, cls = "btn small") => h("button", { class: cls, text, onclick: fn });
    box.replaceChildren(
      v.locked
        ? row("Locked with a passphrase", "cloak asks for it when it starts.", b("Remove", () => lockSheet("off"), "btn small ghost"))
        : row("Lock with a passphrase", "Asked for when cloak starts, instead of keeping the key in your system's keychain.", b("Lock…", () => lockSheet("lock"))),
      v.locked ? idleRow(st, save) : row("Lock when idle", "Needs a passphrase: with one, cloak locks itself after a while without input, and when your computer sleeps or its screen locks.", b("Lock…", () => lockSheet("lock"), "btn small ghost")),
      v.locked ? row("Lock now", "Forgets the key until you enter your passphrase again. Shortcut: " + (MAC ? "⌘L" : "Ctrl+L") + ".", b("Lock now", () => { document.querySelectorAll(".layer").forEach((l) => l.remove()); lockNow(); })) : null,
      v.locked ? row("Duress passphrase", "Entered instead of yours, it destroys everything here and opens an empty cloak.", b("Set…", () => lockSheet("duress")), b("Remove", () => lockSheet("duress-off"), "btn small ghost")) : null,
      row("Wipe everything now", "Your identity, contacts, credentials, settings and history, for good. Shortcut: Ctrl+Shift+Delete.", b("Wipe…", wipeSheet, "btn small ghost danger")),
      coverage);
  }).catch((x) => box.replaceChildren(errLine(x.message)));
  call("vault_status").then((st) => coverage.replaceChildren(...coverageRows(st))).catch(() => {});
  return box;
}

// What the vault covers: everything of cloak's, but for what's listed
// here, each with why (as `cloak vault status`).
function coverageRows(st) {
  const all = [...st.unencrypted, ...st.cache];
  const kept = all.filter((f) => f.why);
  const odd = all.filter((f) => !f.why);
  const groups = new Map();
  for (const f of kept) {
    const top = f.name.includes("/") && !f.name.endsWith(".lock") ? f.name.split("/")[0] + "/" : f.name;
    const g = groups.get(f.why) || new Set();
    g.add(top);
    groups.set(f.why, g);
  }
  const duress = !st.locked ? "" : st.duress === true ? " A duress passphrase is set." : st.duress === false ? " No duress passphrase is set." : "";
  return [
    h("div", { class: "switch" }, h("div", { class: "txt" },
      h("b", { text: "What's encrypted" }),
      h("span", { text: `${st.encrypted} file${st.encrypted === 1 ? "" : "s"}: everything cloak keeps (settings, identity, contacts, credentials, history, cloak code's sessions)${kept.length ? ", but for these:" : "."}${duress}` }))),
    ...[...groups].map(([why, names]) => h("div", { class: "kept" }, h("code", { text: [...names].join(", ") }), h("span", { text: why }))),
    odd.length ? caution(`Not encrypted, and should be: ${odd.map((f) => f.name).join(", ")}. Run cloak vault seal to encrypt them.`) : null,
  ];
}

function settingsSheet() {
  sheet((s) => {
    const st = { ...S.ov.settings };
    const save = async () => {
      try { await call("set_settings", { settings: st }); await refresh(); }
      catch (x) { toast(x.message, true); }
    };
    const toggle = (key, title, text) => {
      const t = h("button", { class: "toggle", role: "switch", "aria-checked": st[key] ? "true" : "false", "aria-label": title });
      t.addEventListener("click", () => { st[key] = !st[key]; t.setAttribute("aria-checked", st[key] ? "true" : "false"); save(); });
      return h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: title }), h("span", {}, ...withCode(text))), t);
    };
    const relay = h("input", { class: "input", value: st.relay, spellcheck: "false" });
    relay.addEventListener("change", () => { st.relay = relay.value.trim(); save(); });
    const vpnText = S.ov.status.vpn_ready
      ? "Hides your address from the relay, using your VPN provider."
      : "Set up your VPN provider first, under System VPN: until then messages go over Tor.";
    const login = h("button", { class: "toggle", role: "switch", "aria-checked": "false", "aria-label": "Start cloak when you log in" });
    call("autostart", { on: null }).then((on) => login.setAttribute("aria-checked", on ? "true" : "false")).catch(() => login.disabled = true);
    login.addEventListener("click", async () => {
      const on = login.getAttribute("aria-checked") !== "true";
      try { login.setAttribute("aria-checked", (await call("autostart", { on })) ? "true" : "false"); }
      catch (x) { toast(x.message, true); }
    });
    s.show(h("h2", { text: "Settings" }),
      h("div", { class: "section", text: "Look" }),
      themePicker(),
      h("div", { class: "section", text: "Privacy" }),
      h("div", { class: "panel" },
        toggle("vpn", "Connect through your VPN", vpnText),
        toggle("direct", "Connect to the relay directly when no VPN is set up", "Faster than Tor, but the relay sees your address (never your messages). Off: without your VPN, messages go over Tor."),
        toggle("vpn_only", "Never connect without your VPN", "Without your VPN, stay offline: not over Tor, not directly."),
        toggle("notify", "Notifications", "Say who sent something when the window is in the background, never what. While cloak is locked, not even who."),
        captureRow(st, save),
        toggle("keep_metadata", "Send files with their metadata", "Off: a copy of each photo, PDF or office file is sent without where it was taken, the camera, the author or the software; a folder without its files' times. Your files stay as they are."),
        toggle("cover", "Cover traffic in live chats", "Send dummy messages at random moments while a live chat is open, and yours among them, so nobody watching can tell when you write. About 1 MB an hour each way; a message waits about a second. It doesn't hide that you're chatting."),
        toggle("history", "Keep history on this device", S.ov.history_problem ? S.ov.history_problem : S.ov.history_key === "keychain"
          ? "Encrypted on disk, with a key in your system's keychain. Off: conversations are forgotten when you quit."
          : "Encrypted on disk, but this system has no keychain, so its key sits next to it, readable by you alone. Off: forgotten when you quit.")),
      h("div", { class: "section", text: "Lock and wipe" }),
      lockPanel(st, save),
      h("div", { class: "section", text: "Running" }),
      h("div", { class: "panel" },
        toggle("tray", "Keep running in the tray", "Closing the window keeps cloak receiving. Quit from the tray icon."),
        h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: "Start cloak when you log in" }), h("span", { text: "In the tray, without opening the window." })), login)),
      h("div", { class: "section", text: "Files and network" }),
      h("div", { class: "field" }, h("label", { text: "Save received files in" }),
        h("div", { style: "display:flex;gap:8px" }, h("input", { class: "input", value: S.ov.downloads, readonly: true, title: S.ov.downloads }),
          h("button", { class: "btn", text: "Change", onclick: async () => {
            const d = await T.dialog.open({ directory: true });
            if (d) { st.downloads = d; await save(); s.close(); settingsSheet(); }
          } }))),
      h("div", { class: "field" }, h("label", { text: "Relay" }), relay),
      h("div", { class: "section", text: "Your identity" }),
      h("div", { class: "field" }, h("label", { text: "Your age key" }),
        h("div", { style: "display:flex;gap:8px" }, h("input", { class: "input", value: S.ov.me.age, readonly: true, style: "font-family:var(--mono);font-size:12px" }),
          h("button", { class: "btn", title: "Copy your key", "aria-label": "Copy your key", onclick: () => copy(S.ov.me.age, "your key") }, icon("copy"))),
        h("div", { class: "help", text: "Anyone can seal files for you with it, using cloak or the age tool." })),
      S.ov.me.age_pq ? h("div", { class: "field" }, h("label", { text: "Your post-quantum age key" }),
        h("div", { style: "display:flex;gap:8px" }, h("input", { class: "input", value: S.ov.me.age_pq, readonly: true, title: S.ov.me.age_pq, style: "font-family:var(--mono);font-size:12px" }),
          h("button", { class: "btn", title: "Copy your post-quantum key", "aria-label": "Copy your post-quantum key", onclick: () => copy(S.ov.me.age_pq, "your post-quantum key") }, icon("copy"))),
        h("div", { class: "help", text: "The same, but safe from future quantum computers too, for age versions that know it. Your contacts' apps learn it by themselves, and seal for it." })) : null,
      h("div", { class: "field" }, h("label", { text: "Devices" }),
        h("div", {}, h("button", { class: "btn small", onclick: () => { s.close(); devicesSheet(); } }, icon("devices"), "Link another device")),
        h("div", { class: "help", text: S.ov.me.linked ? "This identity is linked to more than one device." : "Use this identity on another computer too." })),
      h("div", { class: "field" }, h("label", { text: "Backup" }),
        h("div", { style: "display:flex;gap:8px;flex-wrap:wrap" },
          h("button", { class: "btn small", onclick: () => { s.close(); backupSheet(); } }, icon("archive"), "Back up identity and contacts"),
          h("button", { class: "btn small ghost", onclick: () => { s.close(); restoreSheet(); } }, "Restore from a backup")),
        h("div", { class: "help", text: "One file, encrypted with a passphrase, for when this computer is lost. Message history isn't in it." })),
      h("div", { class: "foot" },
        h("span", { class: "help left", text: `cloak ${S.ov.version}` }),
        h("button", { class: "btn ghost danger", text: "Clear history", onclick: async () => {
          if (!confirm("Clear every conversation's history on this device?")) return;
          await call("clear_history"); s.close(); await refresh(); home();
        } }),
        h("button", { class: "btn primary", text: "Done", onclick: s.close })));
  }, { wide: true, focus: false });
}

function newMenu() {
  sheet((s) => {
    const item = (ic, title, text, fn) => h("button", { class: "li", style: "width:100%;text-align:left", onclick: () => { s.close(); fn(); } },
      h("div", { class: "ai" }, icon(ic)), h("div", { class: "txt" }, h("b", { text: title }), h("span", { text })));
    s.show(h("h2", { text: "Start something" }), h("div", { class: "list", style: "margin-bottom:0" },
      item("handshake", "Pair with someone", "Swap keys with a code, once", () => codeOpen("pair")),
      item("users", "New group", "Several contacts at once", newGroup),
      item("chat", "Chat with a code", "With anyone, nothing kept", () => codeOpen("chat")),
      item("upload", "Send with a code", "A file or folder", pickAndSend),
      item("port", "Share a port", "Your dev server, on their localhost", () => shareSheet()),
      item("lock", "Seal a file", "Or open a sealed one", sealSheet),
      item("devices", "Your devices", "Use this identity elsewhere", devicesSheet)));
  });
}

// ---------------------------------------------------------------- drag and drop

async function setupDrop() {
  const drop = document.getElementById("drop");
  const card = drop.querySelector(".card");
  const label = () => {
    const c = S.open && conv(S.open);
    if (c && c.kind !== "live") return [`Send to ${c.kind === "group" ? "@" + c.name : c.name}`, "End-to-end encrypted"];
    return ["Send with a code", "You'll get a code to give them"];
  };
  await T.webview.getCurrentWebview().onDragDropEvent((e) => {
    const p = e.payload;
    if (p.type === "enter" || p.type === "over") {
      if (document.querySelector(".layer")) return;
      const [title, text] = label();
      card.replaceChildren(icon("upload"), h("b", { text: title }), h("span", { text }));
      drop.classList.add("on");
    } else if (p.type === "leave") {
      drop.classList.remove("on");
    } else if (p.type === "drop") {
      drop.classList.remove("on");
      if (document.querySelector(".layer") || !p.paths || !p.paths.length) return;
      const c = S.open && conv(S.open);
      if (c && c.kind !== "live") sendFiles(S.open, p.paths);
      else {
        if (p.paths.length > 1) toast("One file or folder per code: sending the first.");
        codeOpen("files", { paths: [p.paths[0]] });
      }
    }
  });
}

// ---------------------------------------------------------------- threads

// Where a message goes: the timeline, or the thread it answers.
function rootOf(id) {
  let m = S.msgs.get(id);
  for (let i = 0; m && m.reply_to && S.msgs.has(m.reply_to) && i < 50; i++) m = S.msgs.get(m.reply_to);
  return m ? m.id : id;
}

function place(m, c, animate) {
  S.msgs.set(m.id, m);
  const root = m.reply_to && S.msgs.has(m.reply_to) ? rootOf(m.reply_to) : null;
  if (!root || root === m.id) {
    addRow(S.main, m, c, animate);
    if (S.th && S.th.root === m.id) addRow(S.th, m, c, false);
    return S.main;
  }
  const kids = S.threads.get(root) || new Set();
  const isNew = !kids.has(m.id);
  kids.add(m.id);
  S.threads.set(root, kids);
  if (isNew) addRow(S.main, S.msgs.get(root), c, false); // its chip
  if (S.th && S.th.root === root) {
    const near = S.th.tl.scrollHeight - S.th.tl.scrollTop - S.th.tl.clientHeight < 140;
    addRow(S.th, m, c, animate);
    countLine();
    if (near || m.mine) S.th.tl.scrollTop = S.th.tl.scrollHeight;
    return S.th;
  }
  return null;
}

function threadChip(root, kids) {
  const replies = [...kids].map((k) => S.msgs.get(k)).filter(Boolean);
  const people = [...new Map(replies.map((r) => [r.from, r])).values()].slice(-3);
  const last = replies.reduce((a, b) => (b.at > a.at ? b : a), replies[0]);
  return h("button", { class: "thread-chip", onclick: () => openThread(root), "aria-label": `Open the thread: ${replies.length} replies` },
    h("span", { class: "faces" }, ...people.map((r) => avatar({ name: r.mine ? (S.ov.me.name || "you") : r.from, key: r.mine ? S.ov.me.key : r.from }, "xs"))),
    h("b", { text: replies.length === 1 ? "1 reply" : `${replies.length} replies` }),
    h("span", { text: last ? when(last.at) : "" }));
}

function countLine() {
  if (!S.th) return;
  const n = (S.threads.get(S.th.root) || new Set()).size;
  S.th.count.textContent = n ? (n === 1 ? "1 reply" : `${n} replies`) : "No replies yet";
}

function hoverPicker(tl) {
  tl.addEventListener("mouseover", (e) => {
    const r = e.target.closest && e.target.closest(".row");
    if (r && r !== tl.lastPicked) { tl.lastPicked = r; placePicker(r, tl); }
  });
}

function openThread(root) {
  const c = conv(S.open);
  const m = S.msgs.get(root);
  if (!c || !m) return;
  if (S.th && S.th.root === root) { S.th.ta.focus(); return; }
  const split = document.querySelector("#main .split");
  const had = !!S.th;
  closeThread(true);
  const tl = h("div", { class: "timeline thread-tl" });
  const count = h("div", { class: "thread-count" });
  const ta = h("textarea", { rows: 1, placeholder: "Reply in the thread", spellcheck: "true" });
  const send = h("button", { class: "send", "aria-label": "Send the reply" }, icon("send"));
  const grow = () => {
    ta.style.height = "auto";
    ta.style.height = Math.min(ta.scrollHeight, 160) + "px";
    send.classList.toggle("ready", ta.value.trim().length > 0);
  };
  const submit = async () => {
    const text = ta.value;
    if (!text.trim()) return;
    ta.value = ""; grow();
    try { await call("send_text", { conv: S.open, text, replyTo: root }); }
    catch (e) { toast(e.message, true); }
  };
  ta.addEventListener("input", grow);
  ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); submit(); } });
  send.addEventListener("click", submit);
  hoverPicker(tl);
  const pane = h("aside", { class: "thread" + (had || reduced ? "" : " enter"), "aria-label": "Thread" },
    h("header", { class: "thread-head" },
      h("div", { class: "who" }, h("h2", { text: "Thread" }), h("div", { class: "sub", text: c.kind === "group" ? "@" + c.name : "with " + c.name })),
      h("button", { class: "icon-btn", title: "Close the thread (Esc)", "aria-label": "Close the thread", onclick: () => closeThread() }, icon("x"))),
    h("div", { class: "tl-wrap" }, tl),
    h("div", { class: "composer" }, h("div", { class: "compose-box" }, ta, send)));
  const width = () => clampThread(S.ov.settings.thread_width || 380);
  pane.style.width = width() + "px";
  const handle = h("div", { class: "split-handle", role: "separator", "aria-orientation": "vertical", "aria-label": "Thread width", tabindex: "0" });
  splitter(handle, {
    get: () => pane.offsetWidth, dir: -1, min: 300, max: () => Math.max(300, split.offsetWidth - 380),
    set: (w) => { pane.style.width = w + "px"; },
    save: (w) => saveSetting({ thread_width: Math.round(w) }),
    reset: () => 380,
  });
  split.append(handle, pane);
  const P = { tl, rows: new Map(), last: null, root, count, pane, handle, ta };
  S.th = P;
  addRow(P, m, c, false);
  tl.append(count);
  P.last = { at: m.at, kind: "system" }; // replies start their own run below the line
  const replies = [...(S.threads.get(root) || [])].map((k) => S.msgs.get(k)).filter(Boolean).sort((a, b) => a.at - b.at);
  for (const r of replies) addRow(P, r, c, false);
  countLine();
  for (const [id, el] of S.main.rows) el.classList.toggle("in-thread", id === root);
  tl.scrollTop = tl.scrollHeight;
  setTimeout(() => ta.focus(), 60);
}

function clampThread(w) {
  const split = document.querySelector("#main .split");
  const max = split ? Math.max(300, split.offsetWidth - 380) : 600;
  return Math.max(300, Math.min(max, w));
}

function closeThread(instant) {
  const P = S.th;
  if (!P) return;
  S.th = null;
  if (S.main) for (const el of S.main.rows.values()) el.classList.remove("in-thread");
  P.handle.remove();
  if (instant || reduced) { P.pane.remove(); return; }
  P.pane.classList.add("leave");
  setTimeout(() => P.pane.remove(), 220);
}

// Leaving a conversation or the VPN view.
function leaving() {
  closeThread(true);
  S.main = null;
  if (S.open === "vpn") { call("vpn_watch", { on: false }); S.vpn.listEl = null; }
}

// ---------------------------------------------------------------- split panes

// Dragging (or arrow keys on) a handle resizes the pane beside it.
// dir: 1 when dragging right makes it wider, -1 when it makes it narrower.
function splitter(handle, o) {
  const clamp = (w) => Math.round(Math.max(o.min, Math.min(o.max(), w)));
  handle.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    e.preventDefault();
    handle.setPointerCapture(e.pointerId);
    const x0 = e.clientX, w0 = o.get();
    document.body.classList.add("resizing");
    handle.classList.add("on");
    const move = (ev) => o.set(clamp(w0 + o.dir * (ev.clientX - x0)));
    const up = () => {
      handle.removeEventListener("pointermove", move);
      handle.removeEventListener("pointerup", up);
      handle.removeEventListener("pointercancel", up);
      document.body.classList.remove("resizing");
      handle.classList.remove("on");
      o.save(o.get());
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", up);
    handle.addEventListener("pointercancel", up);
  });
  handle.addEventListener("keydown", (e) => {
    const step = e.shiftKey ? 64 : 16;
    const d = e.key === "ArrowRight" ? step : e.key === "ArrowLeft" ? -step : 0;
    if (!d) return;
    e.preventDefault();
    o.set(clamp(o.get() + o.dir * d));
    o.save(o.get());
  });
  handle.addEventListener("dblclick", () => { o.set(clamp(o.reset())); o.save(o.get()); });
}

function setupRail() {
  const app = document.getElementById("app");
  const rail = document.querySelector(".rail");
  const set = (w) => { app.style.setProperty("--rail", w + "px"); movePill(false); };
  if (S.ov.settings.rail_width) set(Math.max(240, Math.min(460, S.ov.settings.rail_width)));
  const handle = h("div", { class: "split-handle rail-handle", role: "separator", "aria-orientation": "vertical", "aria-label": "Sidebar width", tabindex: "0" });
  splitter(handle, {
    get: () => rail.offsetWidth, dir: 1, min: 240, max: () => Math.min(460, window.innerWidth - 520),
    set, save: (w) => saveSetting({ rail_width: w }), reset: () => 300,
  });
  rail.append(handle);
  window.addEventListener("resize", () => { if (S.th) S.th.pane.style.width = clampThread(S.th.pane.offsetWidth) + "px"; });

  const entry = h("button", { class: "vpn-entry", id: "vpn-entry", onclick: () => vpnView() },
    h("div", { class: "avatar vpn-glyph" }, icon("shield")),
    h("div", { class: "name", text: "System VPN" }),
    h("div", { class: "preview", text: "Checking…" }),
    h("i", { class: "lamp" }));
  document.getElementById("convs").before(entry);
}

async function saveSetting(patch) {
  Object.assign(S.ov.settings, patch);
  try { await call("set_settings", { settings: S.ov.settings }); }
  catch (e) { toast(e.message, true); }
}

// ---------------------------------------------------------------- themes

const THEMES = [
  ["night", "Night", "#090718", "#17143a", "#00ecff", "#a855f7"],
  ["cyberwave", "Cyberwave", "#030208", "#150a2a", "#00ecff", "#ff2ed6"],
  ["diva", "Diva", "#fff5fa", "#ffe4f1", "#ff4fa3", "#c04bff"],
  ["dusk", "Dusk", "#120818", "#281533", "#ffa866", "#d65cb6"],
  ["aurora", "Aurora", "#041312", "#0d2a26", "#48f0aa", "#788cff"],
  ["deepsea", "Deep Sea", "#020b1f", "#0a1f45", "#40e0ff", "#6e5aff"],
  ["ember", "Ember", "#110d0b", "#261d1a", "#ff8020", "#ffb43c"],
  ["terminal", "Terminal", "#020602", "#0a1a0a", "#39ff14", "#beff78"],
  ["daylight", "Daylight", "#f8f9fc", "#eceef7", "#265ceb", "#7c3aed"],
  ["lavender", "Lavender", "#f7f4fe", "#ebe4fb", "#7c3aed", "#c026d3"],
  ["mint", "Mint", "#f3fbf7", "#e2f3eb", "#059669", "#0ea5e9"],
  ["contrast", "Contrast", "#000000", "#1c1c1c", "#ffde00", "#ffffff"],
];
const LIGHT = new Set(["daylight", "diva", "lavender", "mint"]);

function applyTheme(t, animate) {
  const root = document.documentElement;
  const name = THEMES.some(([id]) => id === t) ? t : "night";
  if ((root.dataset.theme || "night") === name) return;
  if (animate && !reduced) {
    root.classList.add("theming");
    setTimeout(() => root.classList.remove("theming"), 320);
  }
  if (name === "night") delete root.dataset.theme; else root.dataset.theme = name;
  if (LIGHT.has(name)) root.dataset.tone = "light"; else delete root.dataset.tone;
}

function themePicker() {
  const now = S.ov.settings.theme || "night";
  const box = h("div", { class: "themes", role: "radiogroup", "aria-label": "Theme" });
  for (const [id, label, bg, surface, accent, second] of THEMES) {
    const b = h("button", { class: "theme", role: "radio", "aria-checked": id === now ? "true" : "false", "aria-label": label,
      onclick: () => {
        box.querySelectorAll(".theme").forEach((x) => x.setAttribute("aria-checked", "false"));
        b.setAttribute("aria-checked", "true");
        applyTheme(id, true);
        saveSetting({ theme: id });
      } },
      h("div", { class: "swatch", style: `background:${bg}` },
        h("i", { style: `background:${surface}` }),
        h("i", { style: `background:linear-gradient(120deg, ${accent}, ${second})` }),
        h("i", { style: `background:${surface}` })),
      h("span", { text: label }));
    box.append(b);
  }
  return box;
}

// ---------------------------------------------------------------- the system VPN

const KINDS = [["all", "All"], ["vpn", "VPN"], ["direct", "Direct"], ["blocked", "Blocked"]];

async function vpnPoll() {
  try { S.vpn.info = await call("vpn_info"); }
  catch (e) { S.vpn.info = null; }
  // While it's off, its settings are read from what it kept (and changed
  // here, for it to take when it starts).
  if (S.vpn.info && S.vpn.info.state === "off") {
    try { S.vpn.off = await call("vpn_settings"); S.vpn.offErr = null; }
    catch (e) { S.vpn.off = null; S.vpn.offErr = e.message; }
  }
  renderVpnEntry();
  return S.vpn.info;
}

// ---------------------------------------------------------------- the kill switch

// While it blocks the internet without a working VPN: a banner over every
// screen, which can't be closed, with the way out. Everything needed is in
// the app, as there may be no internet to look anything up.
function renderBlocked(b) {
  S.blocked = b;
  renderVpnEntry();
  if (S.ov && S.ov.status) renderRoute(S.ov.status);
  const sub = document.getElementById("vpn-sub");
  if (sub) sub.textContent = vpnSub(S.vpn.info);
  const old = document.getElementById("ks-banner");
  if (!b) {
    if (old) old.remove();
    document.body.classList.remove("ks");
    document.body.style.removeProperty("--ks-h");
    return;
  }
  const lede = b.kind === "held"
    ? "The VPN isn't running, and its kill switch stops everything else from reaching the internet: websites, mail and updates won't work until you start the VPN or turn the kill switch off."
    : `The VPN can't connect, and its kill switch stops everything else from reaching the internet.${b.why ? ` Why: ${b.why}` : ""}`;
  const start = h("button", { class: "ks-btn solid", onclick: () => blockedStart(start) }, icon("power"), h("span", { text: "Start the VPN" }));
  const banner = h("div", { id: "ks-banner", role: "alert" },
    h("div", { class: "ks-mark" }, icon("alert")),
    h("div", { class: "ks-text" },
      h("strong", { text: "Your internet is blocked by the cloak kill switch" }),
      h("p", { text: lede })),
    h("div", { class: "ks-actions" },
      start,
      h("button", { class: "ks-btn", text: "Turn the kill switch off", onclick: () => liftSheet() }),
      h("button", { class: "ks-link", text: "Or do it in a terminal", onclick: () => commandsSheet() })));
  if (old) old.replaceWith(banner); else document.body.prepend(banner);
  document.body.classList.add("ks");
  // What's left of the window for the rest, as the banner wraps.
  if (!S.blockedSize) {
    S.blockedSize = new ResizeObserver(() => {
      const b = document.getElementById("ks-banner");
      document.body.style.setProperty("--ks-h", (b ? b.offsetHeight : 0) + "px");
    });
  }
  S.blockedSize.disconnect();
  S.blockedSize.observe(banner);
}

// The short form, for the VPN's row, its screen and the status line.
function blockedLine() {
  return S.blocked && S.blocked.kind === "held" ? "Internet blocked: kill switch on" : "Can't connect: internet blocked";
}

async function blockedCheck() {
  try { renderBlocked(await call("vpn_blocked")); } catch { /* not knowable: leave it */ }
}

async function blockedStart(btn) {
  await vpnStart(null, btn);
  await blockedCheck();
}

// The commands, each with a Copy button: for when the buttons can't (no
// administrator's password, say).
function commandList(b, labels = true) {
  const list = h("div", { class: "ks-cmds" });
  let last = "";
  for (const [what, cmd] of b.commands) {
    if (labels && what !== last) list.append(h("div", { class: "ks-what", text: what }));
    last = what;
    list.append(h("div", { class: "ks-cmd" }, h("code", { text: cmd }),
      h("button", { class: "btn small ghost", text: "Copy", onclick: () => copy(cmd, "the command") })));
  }
  return list;
}

function terminalNote(b) {
  return h("p", { class: "help", text: (b.platform === "windows"
    ? "In an Administrator terminal (Start menu, type \"terminal\", right-click it, Run as administrator). "
    : "In a terminal; each asks for your password. ") + `All of this is also in ${b.help_file}.` });
}

function commandsSheet() {
  const b = S.blocked;
  if (!b) return;
  sheet((s) => s.show(
    h("h2", { text: "Get your internet back from a terminal" }),
    h("p", { class: "lede", text: "The same as the buttons: start the VPN, or turn the kill switch off so your traffic goes out directly, outside the VPN." }),
    commandList(b), terminalNote(b),
    h("div", { class: "foot" }, h("button", { class: "btn primary", text: "Done", onclick: s.close }))), { focus: false });
}

function liftSheet() {
  const b = S.blocked;
  sheet((s) => {
    const err = h("div");
    const go = h("button", { class: "btn danger solid", text: "Turn it off", onclick: async () => {
      go.disabled = true; go.textContent = "Waiting for your password…";
      try {
        await call("vpn_restore");
        s.close();
        toast("The kill switch is off: your traffic goes out directly, outside the VPN");
      } catch (e) {
        if (e.message !== "cancelled") err.replaceChildren(errLine(`${e.message}. Use one of the commands below instead.`));
        go.disabled = false; go.textContent = "Turn it off";
      }
      await vpnPoll();
      await blockedCheck();
    } });
    s.show(
      h("h2", { text: "Turn the kill switch off?" }),
      h("p", { class: "lede", text: "Your internet works again, but your traffic goes out directly, outside the VPN, so websites see your real address until you start the VPN again. Your system asks for an administrator's password." }),
      err,
      b ? h("div", { class: "field" }, h("label", { text: "Or in a terminal" }), commandList({ ...b, commands: b.commands.slice(1, 2) }, false), terminalNote(b)) : null,
      h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Cancel", onclick: s.close }), go));
  }, { focus: false });
}

function vpnRoute(info) {
  const st = info && info.status;
  if (!st) return "";
  if (st.vpn_paused) return "Paused: going out directly";
  if (st.default === "direct") return "Watching and blocking, no VPN";
  if (st.default === "block") return "Blocking everything";
  const countries = [...new Set((st.profiles || []).flatMap((p) => p.countries || []))];
  return countries.length && countries.length <= 3 ? `Through ${countries.map((c) => c.toUpperCase()).join(", ")}` : "Everything through the VPN";
}

function renderVpnEntry() {
  const el = document.getElementById("vpn-entry");
  if (!el) return;
  const info = S.vpn.info;
  const state = info ? info.state : "off";
  el.dataset.state = S.blocked ? "blocked" : state;
  el.classList.toggle("on", S.open === "vpn");
  el.querySelector(".preview").textContent =
    S.blocked ? blockedLine() :
    !info ? "Not available" :
    state === "on" ? vpnRoute(info) :
    state === "locked" ? "On, started outside cloak" :
    info.configured.length ? "Off" : "Not set up";
}

function host(e) { return e.port ? `${e.host}:${e.port}` : e.host; }

function vpnView() {
  leaving();
  if (S.open !== "vpn") S.vpn.configure = false;
  S.open = "vpn";
  call("viewing", { conv: null });
  renderRail();
  renderVpnEntry();
  const main = document.getElementById("main");
  const view = h("section", { class: "vpnview view-in" });
  main.replaceChildren(view);
  S.vpn.view = view;
  drawVpn();
  vpnPoll().then(drawVpn);
  call("vpn_watch", { on: true });
  clearInterval(S.vpn.timer);
  S.vpn.timer = setInterval(async () => {
    if (S.open !== "vpn") { clearInterval(S.vpn.timer); return; }
    const before = S.vpn.info && S.vpn.info.state;
    await vpnPoll();
    if (S.open !== "vpn") return;
    if ((S.vpn.info && S.vpn.info.state) !== before) drawVpn(); else vpnNumbers();
  }, 2000);
}

async function vpnDo(request, ok) {
  if (S.vpn.info && S.vpn.info.state === "off") {
    try {
      await call("vpn_settings_change", { request });
      toast("Saved. The VPN uses it when you turn it on.");
      await vpnPoll();
      if (S.open === "vpn") drawVpn();
    } catch (e) { toast(e.message, true); }
    return;
  }
  try {
    const r = await call("vpn_request", { request });
    if (!r.ok) throw new Error(r.text || "it said no");
    if (ok) toast(ok);
    await vpnPoll();
    if (S.open === "vpn") drawVpn();
  } catch (e) { toast(e.message, true); }
}

async function vpnStart(route, btn) {
  if (btn) { btn.disabled = true; btn.classList.add("busy"); btn.lastChild.textContent = "Waiting for your password…"; }
  try {
    await call("vpn_start", { default: route || null });
    toast(route === "direct" ? "Watching your connections" : "The VPN is on");
  } catch (e) {
    if (e.message !== "cancelled") toast(e.message, true);
  }
  await vpnPoll();
  if (S.open === "vpn") drawVpn();
}

async function vpnStop(btn) {
  if (btn) { btn.disabled = true; btn.lastChild.textContent = "Stopping…"; }
  try { await call("vpn_stop"); toast("The VPN is off. Your network is back to normal."); }
  catch (e) { toast(e.message, true); }
  await vpnPoll();
  if (S.open === "vpn") drawVpn();
}

function drawVpn() {
  const view = S.vpn.view;
  if (!view || S.open !== "vpn") return;
  const info = S.vpn.info;
  const state = info ? info.state : "off";
  // Its settings are a page of their own, opened with Configure; on or
  // off, the same settings (off, they're kept for when it starts).
  const configuring = S.vpn.configure && info && state !== "locked";
  const tab = configuring ? S.vpn.tab || "hosts" : "overview";
  const head = h("header", { class: "chat-head" });
  if (configuring) {
    head.append(
      h("button", { class: "icon-btn back", title: "Back", "aria-label": "Back to the VPN", onclick: () => { S.vpn.configure = false; drawVpn(); } }, icon("back")),
      h("div", { class: "who" }, h("h2", { text: "VPN settings" }),
        h("div", { class: "sub", text: state !== "on" ? "The VPN is off: changes are kept for when you turn it on" : tab === "advanced" ? "These apply the next time the VPN starts" : "Changes apply now" })));
  } else {
    head.append(
      h("div", { class: "avatar vpn-glyph" + (state === "on" ? " live" : "") }, icon("shield")),
      h("div", { class: "who" }, h("h2", { text: "System VPN" }), h("div", { class: "sub", id: "vpn-sub", text: vpnSub(info) })));
    if (info) head.append(h("button", { class: "btn small ghost", onclick: leakCheck }, icon("search"), h("span", { text: "Check for leaks" })));
    if (info && state !== "locked") head.append(h("button", { class: "btn small ghost", onclick: () => { S.vpn.configure = true; drawVpn(); } }, icon("gear"), h("span", { text: "Configure" })));
    if (state === "on") {
      const stop = h("button", { class: "btn small", onclick: () => vpnStop(stop) }, icon("power"), h("span", { text: "Turn off" }));
      head.append(stop);
    }
  }
  const body = h("div", { class: "vpn-body" });
  if (!info) body.append(h("div", { class: "vpn-hero" }, h("p", { class: "lede", text: "The VPN can't be reached from here." })));
  else if (state === "locked") body.append(vpnLocked(info), vpnProviders(info));
  else if (!configuring) {
    if (state === "on") body.append(vpnControls(info), vpnTraffic());
    else body.append(vpnOff(info), vpnProviders(info));
  } else {
    body.append(h("div", { class: "vtabs" }, segmented(VPN_TABS, tab, (v) => { S.vpn.tab = v; drawVpn(); })));
    const st = state === "on" ? info.status || {} : S.vpn.off;
    if (!st) body.append(h("div", { class: "pending" }, icon("alert"), h("span", { text: S.vpn.offErr || "Loading…" })));
    else if (tab === "hosts") body.append(hostsTab(st));
    else if (tab === "lists") body.append(listsTab(st));
    else if (tab === "apps") body.append(appsTab(st));
    else if (tab === "rules") body.append(rulesTab(st));
    else body.append(advancedTab(st, info));
  }
  const was = view.querySelector(".vpn-body");
  const top = was && was.dataset.tab === (S.vpn.tab || "overview") ? was.scrollTop : 0;
  body.dataset.tab = S.vpn.tab || "overview";
  view.replaceChildren(head, body);
  body.scrollTop = top;
  if (state === "on" && tab === "overview") renderEvents(true);
}

// The same checks as `cloak doctor`: what sites see, DNS, IPv6, the
// system VPN and the settings folder.
function leakCheck() {
  sheet((s) => {
    const title = h("h2", { text: "Check for leaks" });
    const about = h("p", { class: "help" }, ...withCode("The same checks as `cloak doctor`. Through your VPN, api.ipify.org says which address sites see and bash.ws which DNS servers looked up a test name."));
    const again = () => h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Check again", onclick: run }), h("button", { class: "btn primary", text: "Done", onclick: s.close }));
    async function run() {
      s.show(title, h("div", { class: "pending" }, icon("clock"), h("span", { text: "Checking; this takes a few seconds…" })), about);
      let r;
      try { r = await call("leak_check"); }
      catch (e) { s.show(title, errLine(e.message), about, again()); return; }
      const checks = r.checks || [];
      const fails = checks.filter((c) => c.result === "fail").length;
      const warns = checks.filter((c) => c.result === "warn").length;
      const lede = fails ? `${fails === 1 ? "One problem" : `${fails} problems`} found: see below for what leaks and how to fix it.`
        : warns ? "No leaks found, but some things are worth a look."
        : "No leaks found.";
      const list = h("div", { class: "panel checks" }, ...checks.map((c) => {
        const at = c.message.indexOf(": ");
        const [what, said] = at > 0 ? [c.message.slice(0, at), c.message.slice(at + 2)] : [c.message, ""];
        const word = { ok: "Fine", warn: "Worth a look", fail: "Problem" }[c.result] || c.result;
        return h("div", { class: "check " + c.result },
          h("span", { class: "check-ic", title: word, "aria-label": word, role: "img" }, icon(c.result === "ok" ? "check" : c.result === "fail" ? "x" : "alert")),
          h("div", { class: "txt" }, h("b", { text: what }), said ? h("span", {}, ...withCode(said[0].toUpperCase() + said.slice(1))) : null));
      }));
      s.show(title, h("p", { class: "lede", text: lede }), list, about, again());
    }
    run();
  }, { wide: true });
}

function vpnSub(info) {
  if (S.blocked) return `${blockedLine()}.`;
  if (!info) return "";
  if (info.state === "on") {
    const st = info.status || {};
    return `On for ${ago(st.uptime || 0)}. ${vpnRoute(info)}.`;
  }
  if (info.state === "locked") return "On, but cloak wasn't given access to it";
  return "Off: this computer connects directly";
}

function ago(secs) {
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`;
  return `${Math.floor(secs / 86400)}d ${Math.floor((secs % 86400) / 3600)}h`;
}

function vpnOff(info) {
  const ready = info.configured.length > 0;
  const go = h("button", { class: "power", disabled: !ready, onclick: () => vpnStart(null, go) }, icon("power"), h("span", { text: "Turn on the VPN" }));
  const changed = S.vpn.off && S.vpn.off.changed;
  const names = info.configured.map(([, n]) => n).join(", ");
  return h("div", { class: "vpn-hero" },
    go,
    h("h1", { text: ready ? "Every app, through your VPN" : "Set up your VPN first" }),
    h("p", { class: "lede", text: ready
      ? `Your whole computer's connections go through ${names}, on tunnels that change as you go. Ads and trackers are blocked. Your system asks for an administrator's password to start it.`
      : "cloak uses the VPN you already pay for. Choose your provider below and give it the WireGuard file or login it asks for." }),
    changed ? h("p", { class: "help", text: "You've changed its hosts, lists, rules or settings: it starts with them." }) : null,
    ready ? h("button", { class: "linkish", text: "Or just watch and block, without a VPN", onclick: (e) => vpnStart("direct", null) }) : null,
    ready ? h("button", { class: "linkish quiet", text: "Network not working since the VPN stopped? Put it back", onclick: async () => {
      try { await call("vpn_restore"); toast("Your network is back to normal"); }
      catch (e) { if (e.message !== "cancelled") toast(e.message, true); }
    } }) : null,
    info.platform === "windows" ? h("p", { class: "help", text: "On Windows only administrators can watch and change it while it runs: start it here, and run cloak as an administrator for the live view." }) : null);
}

function vpnLocked(info) {
  return h("div", { class: "vpn-hero" },
    h("div", { class: "glyph" }, icon("lock")),
    h("h1", { text: "It's on, started somewhere else" }),
    h("p", { class: "lede" }, ...withCode("It was started from a terminal (`sudo cloak up`), which doesn't let this app watch or change it. Stop it there with `sudo cloak down`, then start it here.")));
}

function vpnProviders(info) {
  const list = h("div", { class: "panel" });
  if (!info.configured.length) list.append(h("div", { class: "li empty", text: "No provider set up yet." }));
  for (const [id, name] of info.configured) {
    list.append(h("div", { class: "li" },
      h("div", { class: "ai" }, icon("key")),
      h("div", { class: "txt" }, h("b", { text: name }), h("span", { text: id.startsWith("wireguard:") ? "WireGuard files" : "Credentials saved" })),
      h("button", { class: "icon-btn", title: "Forget " + name, "aria-label": "Forget " + name, onclick: async () => {
        if (!confirm(`Forget your ${name} credentials on this computer?`)) return;
        try { await call("vpn_setup_forget", { id }); await vpnPoll(); drawVpn(); } catch (e) { toast(e.message, true); }
      } }, icon("trash"))));
  }
  return h("div", { class: "vpn-providers" },
    h("div", { class: "section-head" }, h("div", { class: "section", text: "Your VPN providers" }),
      h("button", { class: "btn small", onclick: () => vpnSetup(info) }, icon("plus"), "Add a provider")),
    list,
    h("div", { class: "help", text: `Kept only on this computer, readable by you alone, in ${info.credentials_dir}. The command line tools use them too.` }));
}

function vpnControls(info) {
  const st = info.status || {};
  const profiles = (st.profiles || []).map((p) => p.name);
  const route = st.default;
  const opts = [...profiles.map((p) => [p, profiles.length > 1 ? p : "VPN"]), ["direct", "Direct"], ["block", "Block all"]];
  const routeSeg = segmented(opts, route, (v) => vpnDo({ cmd: "set", profile: null, args: [], route: v }, v === "direct" ? "Going out directly" : v === "block" ? "Blocking everything" : "Through the VPN"));
  const country = h("input", { class: "input", placeholder: "Any", spellcheck: "false", value: (profileOpt(st, "--country") || "").toUpperCase(), "aria-label": "Countries" });
  const setCountry = () => {
    const v = country.value.trim().toLowerCase().replace(/\s+/g, "");
    vpnDo(v ? { cmd: "set", profile: null, args: ["--country", v], route: null } : { cmd: "reset", profile: null }, v ? `Servers in ${v.toUpperCase()}` : "Servers anywhere");
  };
  country.addEventListener("keydown", (e) => { if (e.key === "Enter") setCountry(); });
  country.addEventListener("change", setCountry);
  const pause = st.vpn_paused
    ? h("button", { class: "btn small", onclick: () => vpnDo({ cmd: "resume", what: "vpn" }, "The VPN is back") }, icon("play"), `Resume (paused ${st.vpn_paused})`)
    : h("div", { class: "pause-btns" }, h("span", { class: "help", text: "Pause" }),
        ...[["10 min", 600], ["1 hour", 3600]].map(([l, s]) => h("button", { class: "btn small ghost", text: l, onclick: () => vpnDo({ cmd: "pause", what: "vpn", seconds: s }, `Paused for ${l}: going out directly`) })));
  const block = h("button", { class: "toggle", role: "switch", "aria-checked": st.blocking && !st.blocking_paused ? "true" : "false", "aria-label": "Block ads and trackers" });
  block.addEventListener("click", () => vpnDo({ cmd: st.blocking ? "block-off" : "block-on" }));
  const errors = (st.profiles || []).filter((p) => p.error);
  return h("div", { class: "vpn-controls" },
    errors.length ? h("div", { class: "err", role: "alert" }, icon("alert"), h("span", { text: errors.map((p) => p.error).join("; ") })) : null,
    h("div", { class: "vpn-stats", id: "vpn-stats" }, ...stats(st)),
    h("div", { class: "panel ctl" },
      h("div", { class: "ctl-row" }, h("div", { class: "txt" }, h("b", { text: "Connections go" }), h("span", { text: "Rules in your config still apply first." })), routeSeg),
      h("div", { class: "ctl-row" }, h("div", { class: "txt" }, h("b", { text: "Countries" }), h("span", { text: "Codes like ch, se. Empty for any." })), country),
      h("div", { class: "ctl-row" }, h("div", { class: "txt" }, h("b", { text: "Block ads and trackers" }), h("span", { text: `${(st.blocked_domains || 0).toLocaleString()} domains on ${(st.lists || []).length} lists` })), block),
      h("div", { class: "ctl-row" }, h("div", { class: "txt" }, h("b", { text: "Pause the VPN" }), h("span", { text: "For a site that won't work through it." })), pause)));
}

function profileOpt(st, flag) {
  for (const p of st.profiles || []) {
    const i = (p.options || []).indexOf(flag);
    if (i >= 0) return p.options[i + 1];
  }
  return "";
}

function stats(st) {
  const c = st.counters || {};
  const stat = (n, label, cls) => h("div", { class: "vstat " + cls }, h("b", { text: (n || 0).toLocaleString() }), h("span", { text: label }));
  return [stat(c.vpn, "through the VPN", "vpn"), stat(c.direct, "direct", "direct"), stat((c.blocked || 0) + (c.dns_blocked || 0), "blocked", "blocked"), stat(c.errors, "failed", "failed")];
}

function vpnNumbers() {
  const info = S.vpn.info;
  const sub = document.getElementById("vpn-sub");
  if (sub) sub.textContent = vpnSub(info);
  const box = document.getElementById("vpn-stats");
  if (box && info && info.status) box.replaceChildren(...stats(info.status));
}

// The live list and, beside it, the selected connection.
function vpnTraffic() {
  const q = h("input", { class: "input", placeholder: "Filter by host or program", value: S.vpn.q, spellcheck: "false", "aria-label": "Filter" });
  q.addEventListener("input", () => { S.vpn.q = q.value; renderEvents(true); });
  const freeze = h("button", { class: "icon-btn", title: "Pause the list", "aria-label": "Pause the list", onclick: () => {
    S.vpn.paused = !S.vpn.paused;
    freeze.replaceChildren(icon(S.vpn.paused ? "play" : "pause"));
    freeze.title = S.vpn.paused ? "Resume the list" : "Pause the list";
    if (!S.vpn.paused) renderEvents(true);
  } }, icon(S.vpn.paused ? "play" : "pause"));
  const list = h("div", { class: "events", role: "listbox", "aria-label": "Connections" });
  S.vpn.listEl = list;
  const detail = h("aside", { class: "event-detail" });
  S.vpn.detailEl = detail;
  const split = h("div", { class: "traffic-split" });
  const handle = h("div", { class: "split-handle", role: "separator", "aria-orientation": "vertical", "aria-label": "Details width", tabindex: "0" });
  detail.style.width = Math.max(260, S.vpn.detailW || 320) + "px";
  splitter(handle, {
    get: () => detail.offsetWidth, dir: -1, min: 240, max: () => Math.max(240, split.offsetWidth - 320),
    set: (w) => { detail.style.width = w + "px"; S.vpn.detailW = w; }, save: () => {}, reset: () => 320,
  });
  split.append(h("div", { class: "events-col" }, list), handle, detail);
  drawDetail();
  return h("div", { class: "traffic" },
    h("div", { class: "traffic-bar" }, h("h3", { text: "Live" }),
      segmented(KINDS, S.vpn.kind, (v) => { S.vpn.kind = v; renderEvents(true); }), q, freeze),
    split);
}

function matches(e) {
  if (S.vpn.kind !== "all" && e.what !== S.vpn.kind && !(S.vpn.kind === "blocked" && e.what === "failed")) return false;
  const q = S.vpn.q.trim().toLowerCase();
  return !q || e.host.toLowerCase().includes(q) || (e.program || "").toLowerCase().includes(q);
}

function eventRow(e, fresh) {
  const t = new Date(e.time);
  const el = h("button", { class: "ev " + e.what + (fresh && !reduced ? " new" : "") + (S.vpn.sel === e ? " sel" : ""), role: "option",
    onclick: () => { S.vpn.sel = e; S.vpn.listEl.querySelectorAll(".ev.sel").forEach((x) => x.classList.remove("sel")); el.classList.add("sel"); drawDetail(); } },
    h("span", { class: "t", text: t.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) }),
    h("i", { class: "vdot" }),
    h("span", { class: "hst", text: host(e), title: host(e) }),
    h("span", { class: "prog", title: e.app || "", text: e.program || "" }),
    h("span", { class: "where", text: e.what === "vpn" ? (e.country ? e.country.toUpperCase() : "VPN") : e.what === "blocked" ? "blocked" : e.what === "failed" ? "failed" : "direct" }));
  el._ev = e;
  return el;
}

function renderEvents(all) {
  const list = S.vpn.listEl;
  if (!list || !list.isConnected) return;
  if (all) {
    const shown = S.vpn.events.filter(matches).slice(-300).reverse();
    list.replaceChildren(...shown.map((e) => eventRow(e, false)));
    if (!shown.length) list.append(h("div", { class: "events-empty", text: S.vpn.events.length ? "Nothing matches." : "Connections show up here as apps make them." }));
  }
}

function vpnEvents(batch) {
  S.vpn.events.push(...batch);
  if (S.vpn.events.length > 3000) S.vpn.events.splice(0, S.vpn.events.length - 3000);
  const list = S.vpn.listEl;
  if (!list || !list.isConnected || S.vpn.paused) return;
  const fresh = batch.filter(matches);
  if (!fresh.length) return;
  const empty = list.querySelector(".events-empty");
  if (empty) empty.remove();
  const top = list.scrollTop < 8;
  const keep = list.scrollHeight - list.scrollTop;
  list.prepend(...fresh.reverse().map((e) => eventRow(e, top)));
  while (list.childElementCount > 300) list.lastElementChild.remove();
  if (!top) list.scrollTop = list.scrollHeight - keep; // stay on what you were reading
}

function drawDetail() {
  const d = S.vpn.detailEl;
  if (!d) return;
  const e = S.vpn.sel;
  if (!e) {
    d.replaceChildren(h("div", { class: "detail-empty" }, icon("globe"), h("span", { text: "Choose a connection to see where it went and why." })));
    return;
  }
  const row = (k, v) => v ? h("div", { class: "kv" }, h("span", { text: k }), h("b", { text: String(v) })) : null;
  const what = { vpn: "Through the VPN", direct: "Direct", blocked: "Blocked", failed: "Failed" }[e.what];
  d.replaceChildren(
    h("div", { class: "detail-head" }, h("i", { class: "vdot " + e.what }), h("span", { text: what })),
    h("h3", { class: "detail-host", text: e.host }),
    h("div", { class: "kvs" },
      row("Port", e.port || null), row("Program", e.program), row("App", e.app), row("Country", e.country && e.country.toUpperCase()),
      row("Server", e.via), row("Because", e.reason), row("Error", e.error),
      row("At", new Date(e.time).toLocaleTimeString())),
    h("div", { class: "detail-actions" },
      e.what === "blocked"
        ? h("button", { class: "btn small", onclick: () => vpnDo({ cmd: "allow", hosts: [e.host], seconds: null }, `${e.host} is allowed`) }, icon("check"), "Allow this host")
        : h("button", { class: "btn small", onclick: () => vpnDo({ cmd: "deny", hosts: [e.host] }, `${e.host} is blocked`) }, icon("ban"), "Block this host"),
      h("button", { class: "btn small ghost", onclick: () => copy(e.host, "host") }, icon("copy"), "Copy")));
}

// Setting up a provider: which one, then what it needs.
function vpnSetup(info) {
  sheet((s) => {
    const pick = () => {
      const grid = h("div", { class: "providers" },
        ...info.providers.map((p) => h("button", { class: "provider", onclick: () => form(p) }, h("b", { text: p.name }))),
        h("button", { class: "provider other", onclick: () => other() }, h("b", { text: "Another provider" }), h("span", { text: "WireGuard files" })));
      s.show(h("h2", { text: "Which VPN do you have?" }),
        h("p", { class: "lede", text: "cloak connects through it with WireGuard. Nothing about your account leaves this computer except to the provider itself." }),
        grid);
    };
    // Provider pages are shown, not opened: a browser opened from here
    // would go out without the VPN.
    const how = (text) => {
      const parts = text.replace(/\n/g, " ").split(/(https?:\/\/[^\s),]+)/);
      return h("div", { class: "how" },
        h("p", {}, ...parts.map((p, i) => (i % 2 ? h("span", { class: "url" }, h("code", { text: p }), h("button", { class: "icon-btn tiny", title: "Copy the link", "aria-label": "Copy the link", onclick: () => copy(p, "link") }, icon("copy"))) : p))),
        /https?:\/\//.test(text) ? h("p", { class: "help", text: "Your browser connects to it directly unless the system VPN is already on." }) : null);
    };
    const done = (name) => {
      s.show(doneMark(), h("h2", { text: `${name} is set up` }),
        h("p", { class: "lede", text: "Turn the VPN on whenever you like. The command line tools use these credentials too, and cloak's own connection to the relay does from its next start." }),
        h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Later", onclick: async () => { s.close(); await vpnPoll(); drawVpn(); } }),
          h("button", { class: "btn primary", text: "Turn on the VPN", onclick: async () => { s.close(); await vpnPoll(); drawVpn(); vpnStart(null, document.querySelector(".vpnview .power")); } })));
    };
    const field = (label, input, help) => h("div", { class: "field" }, h("label", { text: label }), input, help ? h("div", { class: "help", text: help }) : null);
    const inp = (ph, type) => h("input", { class: "input", placeholder: ph || "", type: type || "text", spellcheck: "false", autocomplete: "off" });
    const form = (p) => {
      const a = {};
      const err = h("div");
      const fields = h("div");
      const countries = inp("Any");
      if (p.needs === "conf") {
        let conf = null;
        const chosen = h("div", { class: "files-picked" });
        const key = inp("Private key (44 characters, ending in =)"), addr = inp(p.default_address || "10.64.1.2"), psk = inp("PresharedKey");
        const byHand = h("div", { class: "hidden" }, field("Private key", key), field("Address", addr, p.default_address ? `Leave empty for ${p.default_address}.` : null));
        const choose = h("button", { class: "drop-zone", style: "width:100%", onclick: async () => {
          const path = await T.dialog.open({ multiple: false, directory: false, filters: [{ name: "WireGuard config", extensions: ["conf"] }] });
          if (!path) return;
          try {
            conf = await call("vpn_read_conf", { path });
            chosen.replaceChildren(h("div", { text: path.split(/[\\/]/).pop(), title: path }));
          } catch (e) { err.replaceChildren(errLine(e.message)); }
        } }, icon("upload"), h("div", { text: "Choose the .conf file you downloaded" }));
        fields.append(...[choose, chosen,
          h("button", { class: "linkish", text: "Or type the private key instead", onclick: (e) => { byHand.classList.remove("hidden"); e.target.remove(); key.focus(); } }),
          byHand,
          p.preshared !== "no" ? field(p.preshared === "required" ? "Preshared key" : "Preshared key, if it shows one", psk, p.preshared === "required" ? "Only if your file doesn't have it already." : null) : null].filter(Boolean));
        a.read = () => ({ conf, private_key: key.value || null, address: addr.value || null, preshared_key: psk.value || null });
      } else if (p.needs === "token") {
        const t = inp("Access token", "password");
        fields.append(field("Access token", t));
        a.read = () => ({ token: t.value });
      } else {
        const u = inp("p1234567"), pw = inp("", "password");
        fields.append(field("Username", u), field("Password", pw));
        a.read = () => ({ user: u.value, password: pw.value });
      }
      const save = async () => {
        try {
          await call("vpn_setup_save", { id: p.id, answers: { ...a.read(), countries: countries.value || null } });
          done(p.name);
        } catch (e) { err.replaceChildren(errLine(e.message)); }
      };
      s.show(h("h2", { text: p.name }), how(p.how), fields,
        field("Only servers in", countries, "Country codes like ch, se. Empty for any. You can change it while it runs."),
        err,
        h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Back", onclick: pick }), h("button", { class: "btn primary", text: "Save", onclick: save })));
    };
    const other = () => {
      let paths = [];
      const name = inp("torguard");
      const chosen = h("div", { class: "files-picked" });
      const err = h("div");
      const choose = h("button", { class: "drop-zone", style: "width:100%", onclick: async () => {
        const p = await T.dialog.open({ multiple: true, directory: false, filters: [{ name: "WireGuard config", extensions: ["conf"] }] });
        if (!p) return;
        paths = Array.isArray(p) ? p : [p];
        chosen.replaceChildren(...paths.map((x) => h("div", { text: x.split(/[\\/]/).pop(), title: x })));
      } }, icon("upload"), h("div", { text: "Choose WireGuard .conf files" }));
      s.show(h("h2", { text: "Another provider" }),
        h("p", { class: "lede", text: "Any provider that gives you WireGuard config files works. Download one per server or location you want to use." }),
        choose, chosen, field("A short name for it", name, "Letters, digits, - and _."), err,
        h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Back", onclick: pick }), h("button", { class: "btn primary", text: "Save", onclick: async () => {
          if (!paths.length) { err.replaceChildren(errLine("Choose at least one .conf file.")); return; }
          try { const n = await call("vpn_setup_configs", { name: name.value, paths }); done(`${name.value} (${n} server${n === 1 ? "" : "s"})`); }
          catch (e) { err.replaceChildren(errLine(e.message)); }
        } })));
    };
    pick();
  }, { wide: true });
}

// ---------------------------------------------------------------- VPN settings: hosts, blocklists, rules, advanced

const VPN_TABS = [["hosts", "Hosts"], ["lists", "Blocklists"], ["apps", "Apps"], ["rules", "Rules"], ["advanced", "Advanced"]];

function fromFile(text) {
  return h("span", { class: "tag", title: "Set in " + (S.vpn.info && S.vpn.info.config_path) + ", which needs an administrator to change", text: text || "config file" });
}

function hostsTab(st) {
  const box = (title, help, mine, theirs, add, ok) => {
    const input = h("input", { class: "input", placeholder: "example.com, *.ads.example, =exact.example", spellcheck: "false", "aria-label": title });
    const go = () => {
      const hosts = input.value.split(/[\s,]+/).filter(Boolean);
      if (hosts.length) vpnDo(add(hosts), ok(hosts));
    };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    const list = h("div", { class: "panel hostlist" });
    for (const host of mine) {
      list.append(h("div", { class: "li" }, h("div", { class: "txt" }, h("b", { class: "mono", text: host })),
        h("button", { class: "icon-btn", title: "Remove " + host, "aria-label": "Remove " + host, onclick: () => vpnDo({ cmd: "unlist", hosts: [host] }, `${host} removed`) }, icon("x"))));
    }
    for (const host of theirs) list.append(h("div", { class: "li" }, h("div", { class: "txt" }, h("b", { class: "mono", text: host })), fromFile()));
    if (!mine.length && !theirs.length) list.append(h("div", { class: "li empty", text: "None yet." }));
    return h("section", { class: "vset" },
      h("h3", { text: title }), h("p", { class: "help", text: help }),
      h("div", { class: "addline" }, input, h("button", { class: "btn", onclick: go }, icon("plus"), "Add")),
      list);
  };
  return h("div", { class: "vtab" },
    box("Always blocked", "Blocked whatever the lists say, for every app. A name covers its subdomains; =name means only that exact one.",
      st.deny || [], st.config_deny || [], (hosts) => ({ cmd: "deny", hosts }), (hs) => `Blocking ${hs.join(", ")}`),
    box("Never blocked", "Let through even when a blocklist has them, for a site that breaks. Rules still decide where they go.",
      st.allow || [], st.config_allow || [], (hosts) => ({ cmd: "allow", hosts, seconds: null }), (hs) => `${hs.join(", ")} allowed`));
}

function listsTab(st) {
  const active = new Set((st.lists || []).map((l) => l.name));
  const domains = new Map((st.lists || []).map((l) => [l.name, l.domains]));
  const fromConfig = new Set(st.config_lists || []);
  const presets = st.presets || [];
  const known = new Set(presets.map((p) => p.name));
  const custom = [...active].filter((l) => !known.has(l));
  const row = (name, desc, on) => {
    const t = h("button", { class: "toggle", role: "switch", "aria-checked": on ? "true" : "false", "aria-label": name });
    t.addEventListener("click", () => vpnDo({ cmd: on ? "block-remove" : "block-add", lists: [name] }, on ? `${name} off` : `${name} on: downloading it through the VPN`));
    const n = domains.get(name);
    return h("div", { class: "switch" }, h("div", { class: "txt" },
      h("b", {}, name, fromConfig.has(name) ? fromFile("in config") : null),
      h("span", { text: desc + (on && n ? ` ${n.toLocaleString()} domains.` : "") })), t);
  };
  const master = h("button", { class: "toggle", role: "switch", "aria-checked": st.blocking ? "true" : "false", "aria-label": "Blocking" });
  master.addEventListener("click", () => vpnDo({ cmd: st.blocking ? "block-off" : "block-on" }));
  const url = h("input", { class: "input", placeholder: "https://… a list of domains, one per line", spellcheck: "false", "aria-label": "List address" });
  const addUrl = () => { const v = url.value.trim(); if (v) vpnDo({ cmd: "block-add", lists: [v] }, "Added: downloading it through the VPN"); };
  url.addEventListener("keydown", (e) => { if (e.key === "Enter") addUrl(); });
  return h("div", { class: "vtab" },
    h("section", { class: "vset" },
      h("div", { class: "panel" }, h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: "Blocking" }),
        h("span", { text: st.off
          ? "Blocks the domains on the lists below for every app, by answering their lookups with “no such name”."
          : `${(st.blocked_domains || 0).toLocaleString()} domains blocked for every app, by answering their lookups with “no such name”.` })), master))),
    h("section", { class: "vset" }, h("h3", { text: "Lists" }),
      h("div", { class: "panel" }, ...presets.map((p) => row(p.name, p.description.replace(/`/g, ""), active.has(p.name))))),
    h("section", { class: "vset" }, h("h3", { text: "Your own lists" }),
      h("p", { class: "help", text: "Any list of domains or hosts file, by address. The VPN downloads it through itself and refreshes it now and then." }),
      h("div", { class: "addline" }, url, h("button", { class: "btn", onclick: addUrl }, icon("plus"), "Add")),
      custom.length ? h("div", { class: "panel" }, ...custom.map((c) => row(c, "", true))) : null));
}

function ruleText(r) {
  const parts = [];
  if (r.hosts && r.hosts.length) parts.push(r.hosts.join(", "));
  if (r.programs && r.programs.length) parts.push("from " + r.programs.join(", "));
  if (r.users && r.users.length) parts.push("for " + r.users.join(", "));
  if (r.units && r.units.length) parts.push("in " + r.units.join(", "));
  if (r.ips && r.ips.length) parts.push("to " + r.ips.join(", "));
  if (r.ports && r.ports.length) parts.push("port " + r.ports.join(", "));
  return parts.join(" · ") || "Everything";
}

function routeName(route, st) {
  if (route === "direct") return "Direct";
  if (route === "block") return "Block";
  return (st.profile_names || []).length > 1 ? route : "VPN";
}

// Per-app routes: an app (by its path, its bytes and its flatpak, snap
// or bundle id) through a VPN profile, blocked, or direct by opting in.
function appRouteChip(route, st) {
  return h("span", { class: "route-chip " + (route === "direct" || route === "block" ? route : "vpn"),
    title: route === "direct" ? "Direct: sites it talks to see your real address" : "",
    text: route === "direct" ? "Direct (not private)" : routeName(route, st) });
}

function appsTab(st) {
  const apps = st.apps || [];
  const card = (a) => {
    const mine = a.source === "yours";
    return h("div", { class: "rule" + (mine ? "" : " theirs") + (a.route === "direct" ? " warn" : "") },
      h("div", { class: "rule-n", text: a.running ? "●" : "", title: a.running ? "Running now" : "" }),
      h("div", { class: "rule-what" },
        h("b", { text: a.name }),
        h("span", { class: "mono", text: [a.id, a.path].filter(Boolean).join(" · ") || "by its contents" }),
        a.changed ? h("span", { class: "help warn-text", text: "Changed since you added it (an update?): it goes through the VPN until you add it again." }) : null),
      appRouteChip(a.route, st),
      mine ? h("div", { class: "rule-tools" },
        h("button", { class: "icon-btn", title: "Remove", "aria-label": "Remove " + a.name, onclick: () => vpnDo({ cmd: "app-remove", name: a.name }, `${a.name} removed: it follows your rules again`) }, icon("trash")))
        : fromFile());
  };
  return h("div", { class: "vtab" },
    h("section", { class: "vset" },
      h("div", { class: "section-head" }, h("h3", { text: "Apps" }),
        h("button", { class: "btn small primary", onclick: () => appSheet(st) }, icon("plus"), "Choose an app")),
      h("p", { class: "help", text: "Send one app through a profile of its own, block it, or let it go direct. An app is known by its file, its contents and its Flatpak, Snap or bundle id, so a renamed or copied program is still blocked; one that goes direct must be the very program you chose, and goes through the VPN again once it changes. Apps come before your rules." }),
      h("div", { class: "rules" },
        ...apps.map(card),
        !apps.length ? h("div", { class: "rules-empty", text: "No apps of their own yet: every app follows your rules." }) : null)));
}

function appSheet(st) {
  sheet((s) => {
    const title = h("h2", { text: "Choose an app" });
    let route = (st.profile_names || [])[0] || "block";
    const routes = [...(st.profile_names || []).map((p) => [p, (st.profile_names || []).length > 1 ? p : "Through the VPN"]), ["block", "Block"], ["direct", "Direct"]];
    const warn = h("p", { class: "help warn-text" });
    const showWarn = () => warn.replaceChildren(route === "direct"
      ? "Direct is not private: the sites this app talks to see your real address, and your network sees where it goes. Only for an app you trust that breaks through a VPN." : "");
    const other = h("input", { class: "input", placeholder: "/usr/bin/app, firefox, flatpak:org.mozilla.firefox", spellcheck: "false", "aria-label": "Program or id" });
    const err = h("div");
    const list = h("div", { class: "panel hostlist" }, h("div", { class: "li empty", text: "Looking for running apps…" }));
    async function add(arg) {
      err.replaceChildren();
      let app;
      try { app = await call("vpn_app_resolve", { app: arg, route }); }
      catch (e) { err.replaceChildren(errLine(e.message)); return; }
      s.close();
      const where = route === "direct" ? "goes DIRECT, from your real address" : route === "block" ? "is blocked" : `goes through ${routeName(route, st)}`;
      vpnDo({ cmd: "app", app }, `${app.name} ${where}`);
    }
    s.show(title,
      h("p", { class: "lede", text: "Pick a running app, or give a program's path, its name or its Flatpak, Snap or bundle id." }),
      h("div", { class: "field" }, h("label", { text: "It goes" }), segmented(routes, route, (v) => { route = v; showWarn(); })),
      warn, list,
      h("div", { class: "addline" }, other, h("button", { class: "btn", onclick: () => { const v = other.value.trim(); if (v) add(v); } }, icon("plus"), "Add")),
      err,
      h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Cancel", onclick: s.close })));
    call("vpn_apps_running").then((running) => {
      const known = new Map((st.apps || []).map((a) => [a.id || a.path, a.route]));
      list.replaceChildren(...running.map((r) => h("div", { class: "li" },
        h("div", { class: "txt" }, h("b", { text: r.name }), h("span", { class: "mono", text: r.id || r.path })),
        known.has(r.id || r.path) ? appRouteChip(known.get(r.id || r.path), st) : null,
        h("button", { class: "btn small", text: "Choose", onclick: () => add(r.id || r.path) }))));
      if (!running.length) list.replaceChildren(h("div", { class: "li empty", text: "No apps found running." }));
    }).catch((e) => list.replaceChildren(errLine(e.message)));
  }, { wide: true });
}

function rulesTab(st) {
  const rules = (st.rules || []).map((r) => ({ ...r }));
  const save = (next) => vpnDo({ cmd: "rules", rules: next }, "Rules saved");
  const card = (r, i, mine) => h("div", { class: "rule" + (mine ? "" : " theirs") },
    h("div", { class: "rule-n", text: mine ? i + 1 : "" }),
    h("div", { class: "rule-what" },
      r.name ? h("b", { text: r.name }) : null,
      h("span", { class: "mono", text: ruleText(r) })),
    h("span", { class: "route-chip " + (r.route === "direct" || r.route === "block" ? r.route : "vpn"), text: routeName(r.route, st) }),
    mine ? h("div", { class: "rule-tools" },
      h("button", { class: "icon-btn", title: "Earlier", "aria-label": "Move up", disabled: i === 0, onclick: () => { const n = rules.slice(); [n[i - 1], n[i]] = [n[i], n[i - 1]]; save(n); } }, icon("up")),
      h("button", { class: "icon-btn", title: "Later", "aria-label": "Move down", disabled: i === rules.length - 1, onclick: () => { const n = rules.slice(); [n[i + 1], n[i]] = [n[i], n[i + 1]]; save(n); } }, icon("down")),
      h("button", { class: "icon-btn", title: "Change", "aria-label": "Change", onclick: () => ruleSheet(st, r, (nr) => { const n = rules.slice(); n[i] = nr; save(n); }) }, icon("edit")),
      h("button", { class: "icon-btn", title: "Delete", "aria-label": "Delete", onclick: () => { const n = rules.slice(); n.splice(i, 1); save(n); } }, icon("trash")))
      : fromFile());
  return h("div", { class: "vtab" },
    h("section", { class: "vset" },
      h("div", { class: "section-head" }, h("h3", { text: "Rules" }),
        h("button", { class: "btn small primary", onclick: () => ruleSheet(st, null, (nr) => save([...rules, nr])) }, icon("plus"), "Add a rule")),
      h("p", { class: "help" }, `Each connection takes the first rule it matches, from the top; anything else goes ${routeName(st.default, st) === "VPN" ? "through the VPN" : routeName(st.default, st).toLowerCase()}. Blocked and never-blocked hosts come before all of them.`),
      h("div", { class: "rules" },
        ...rules.map((r, i) => card(r, i, true)),
        !rules.length ? h("div", { class: "rules-empty", text: "No rules of yours yet. For example: your bank direct, or a game's servers blocked." }) : null,
        ...(st.config_rules || []).map((r, i) => card(r, i, false)))));
}

function ruleSheet(st, rule, done) {
  sheet((s) => {
    const r = rule || { hosts: [], programs: [], ports: [], route: "direct" };
    const list = (v) => (v || []).join(", ");
    const field = (label, value, ph, help) => {
      const i = h("input", { class: "input", value, placeholder: ph, spellcheck: "false" });
      return [i, h("div", { class: "field" }, h("label", { text: label }), i, help ? h("div", { class: "help", text: help }) : null)];
    };
    const [name, nameF] = field("Name, for the live view", r.name || "", "My bank");
    const [hosts, hostsF] = field("Hosts", list(r.hosts), "mybank.example, *.games.example", "A name covers its subdomains. Empty: any host.");
    const [programs, progF] = field("Programs", list(r.programs), "firefox, /usr/bin/steam", "The program's file name or full path. Empty: any program.");
    const [ports, portsF] = field("Ports", list(r.ports), "443, 8000-8100", "Empty: any port.");
    const [ips, ipsF] = field("Addresses", list(r.ips), "192.0.2.0/24", "For connections made to an address rather than a name.");
    let route = r.route;
    const routes = [...(st.profile_names || []).map((p) => [p, (st.profile_names || []).length > 1 ? p : "Through the VPN"]), ["direct", "Direct"], ["block", "Block"]];
    const err = h("div");
    const split = (v) => v.split(/[\s,]+/).filter(Boolean);
    s.show(h("h2", { text: rule ? "Change the rule" : "Add a rule" }),
      h("p", { class: "lede", text: "Connections matching everything you fill in go where you choose." }),
      hostsF, progF,
      h("div", { class: "two" }, portsF, ipsF),
      h("div", { class: "field" }, h("label", { text: "They go" }), segmented(routes, route, (v) => { route = v; })),
      nameF, err,
      h("div", { class: "foot" }, h("button", { class: "btn ghost", text: "Cancel", onclick: s.close }),
        h("button", { class: "btn primary", text: rule ? "Save" : "Add", onclick: () => {
          const nr = {
            name: name.value.trim() || null,
            hosts: split(hosts.value), programs: split(programs.value), ips: split(ips.value),
            users: r.users || [], units: r.units || [],
            ports: split(ports.value).map((p) => (/^\d+$/.test(p) ? Number(p) : p)),
            route,
          };
          if (nr.ports.some((p) => typeof p === "number" && (p < 1 || p > 65535))) { err.replaceChildren(errLine("Ports go from 1 to 65535.")); return; }
          s.close();
          done(nr);
        } })));
  }, { wide: true });
}

function advancedTab(st, info) {
  const a = st.advanced || {};
  const want = {
    kill_switch: a.kill_switch != null ? a.kill_switch : st.kill_switch,
    block_ipv6: a.block_ipv6 != null ? a.block_ipv6 : st.block_ipv6,
    udp: a.udp != null ? a.udp : st.udp,
  };
  const pending = !st.off && want.kill_switch !== st.kill_switch || want.block_ipv6 !== st.block_ipv6 || want.udp !== st.udp;
  const send = () => vpnDo({ cmd: "advanced", ...want }, "Saved: restart the VPN to use it");
  const toggle = (key, title, text) => {
    const t = h("button", { class: "toggle", role: "switch", "aria-checked": want[key] ? "true" : "false", "aria-label": title });
    t.addEventListener("click", () => { want[key] = !want[key]; send(); });
    return h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: title }), h("span", { text })), t);
  };
  const restart = h("button", { class: "btn small primary", onclick: async () => {
    restart.disabled = true;
    try { await call("vpn_stop"); } catch (e) { toast(e.message, true); return; }
    vpnStart(null, null);
  } }, "Restart the VPN");
  return h("div", { class: "vtab" },
    pending ? h("div", { class: "pending" }, icon("clock"), h("span", { text: "Changed: these take effect when the VPN restarts. Your system asks for the password again." }), restart) : null,
    h("section", { class: "vset" },
      h("div", { class: "panel" },
        toggle("kill_switch", "Kill switch", "If the VPN stops unexpectedly, nothing leaves this computer until it's back on, or you put the network back from this screen. Your local network still works."),
        toggle("block_ipv6", "Block IPv6", "cloak's tunnels carry IPv4. Refusing IPv6 makes apps fall back at once instead of going around the VPN."),
        h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: "Other UDP" }),
          h("span", { text: "Games, calls and QUIC. Block: apps fall back to TCP through the VPN where they can. Direct: they work, but from your own address." })),
          segmented([["block", "Block"], ["direct", "Direct"]], want.udp, (v) => { want.udp = v; send(); })))),
    vpnOptions(info),
    h("section", { class: "vset" }, h("h3", { text: "Everything else" }),
      h("p", { class: "help" }, ...withCode(`Profiles, DNS and network details are in \`${info.config_path}\`, which an administrator can edit (\`cloak vpn config-example\` shows every setting). Changes made here are kept by the VPN itself and win over that file.`)),
      a.kill_switch != null || a.block_ipv6 != null || a.udp != null
        ? h("button", { class: "btn small ghost", onclick: () => vpnDo({ cmd: "advanced", kill_switch: null, block_ipv6: null, udp: null }, "Back to the config file's settings") }, "Use the config file's settings")
        : null));
}

// Settings for every provider at once (options.env, next to the
// credentials): two providers in a row, and getting past networks that
// block VPNs. Only what the providers set up can do is offered.
function vpnOptions(info) {
  const box = h("div", { class: "vopts" });
  const label = (id) => (id.startsWith("wireguard:") ? id.slice("wireguard:".length) : id);
  const modesOf = (id) => (id.startsWith("wireguard:") ? [] : (info.providers.find((p) => p.id === id) || {}).obfuscate || []);
  // The providers whose servers this computer talks to: with an entry,
  // only the entry's.
  const modesFor = (entry) => {
    const ids = info.configured.map(([id]) => id).filter((id) => !entry || label(id) === entry);
    return ["port", "tcp"].filter((m) => ids.length && ids.every((id) => modesOf(id).includes(m)));
  };
  const draw = (o) => {
    const [entry, countries] = (o.entry || "").split(":");
    const named = (e) => (info.configured.find(([id]) => label(id) === e) || [null, e])[1];
    const save = async (next, ok) => {
      try {
        await call("vpn_options_save", { options: next });
        S.vpn.opts = next;
        toast(ok + (S.vpn.info && S.vpn.info.state === "on" ? ". The system VPN uses it from its next start." : ""));
      } catch (e) { toast(e.message, true); }
      draw(S.vpn.opts);
    };
    const setEntry = (name, cc) => {
      const next = { entry: name ? (cc ? `${name}:${cc}` : name) : null, obfuscate: o.obfuscate };
      if (next.obfuscate && !modesFor(name).includes(next.obfuscate)) next.obfuscate = null;
      save(next, name ? `Entering through ${named(name)}${cc ? " in " + cc.toUpperCase() : ""}` : "One provider per connection");
    };
    const two = info.configured.length >= 2;
    const entryRow = h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: "Enter through" }),
      h("span", { text: two ? "The provider every connection goes in through. Your other providers are the exits." : "Needs two providers: add another one to use this." })),
      two ? segmented([["", "Off"], ...info.configured.map(([id, name]) => [label(id), name])], entry || "", (v) => setEntry(v, v === entry ? countries : "")) : null);
    const cc = h("input", { class: "input", placeholder: "Any", spellcheck: "false", value: (countries || "").toUpperCase(), "aria-label": "Entry countries" });
    cc.addEventListener("change", () => setEntry(entry, cc.value.trim().toLowerCase().replace(/\s+/g, "")));
    cc.addEventListener("keydown", (e) => { if (e.key === "Enter") cc.blur(); });
    const ccRow = entry ? h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: "Entry countries" }), h("span", { text: "Codes like ch, se. Empty for any." })), cc) : null;

    const modes = modesFor(entry);
    const names = { port: "Common port", tcp: "Over TCP" };
    const obf = o.obfuscate && !modes.includes(o.obfuscate) ? [...modes, o.obfuscate] : modes;
    const obfText = modes.length
      ? [modes.includes("port") ? "Common port uses a port networks leave open (443 or 53)." : null,
          modes.includes("tcp") ? "Over TCP looks like one web connection, for networks that only let web traffic out; it's slower." : null].filter(Boolean).join(" ")
      : entry ? `${named(entry)} doesn't offer this. Mullvad does, and IVPN and Windscribe can use a common port.`
      : "Your providers don't all offer this. Mullvad does, and IVPN and Windscribe can use a common port; or enter through one of those.";
    const obfRow = h("div", { class: "switch" }, h("div", { class: "txt" }, h("b", { text: "Get past VPN blocking" }), h("span", { text: obfText })),
      obf.length ? segmented([["", "Off"], ...obf.map((m) => [m, names[m]])], o.obfuscate || "", (v) => save({ entry: o.entry, obfuscate: v || null }, v ? `${names[v]}: on` : "Not disguised")) : null);

    box.replaceChildren(
      h("section", { class: "vset" }, h("h3", { text: "Two providers in a row" }),
        h("p", { class: "help", text: "Connections go in through one provider and out through another. The first sees your address but not the sites you visit; the second sees the sites but not your address. It's slower, as every connection makes two hops." }),
        h("div", { class: "panel" }, entryRow, ccRow)),
      h("section", { class: "vset" }, h("h3", { text: "Networks that block VPNs" }),
        h("p", { class: "help", text: "For hotel, office, school or national networks that block or slow down VPNs: cloak's connections then look less like a VPN." + (entry ? ` With two providers, it applies to ${named(entry)}, the one this computer talks to.` : "") }),
        h("div", { class: "panel" }, obfRow)),
      h("p", { class: "help", text: "Both apply to cloak's own connection to the relay at once, and to the system VPN when it starts. The command line tools use them too." }));
  };
  if (S.vpn.opts) draw(S.vpn.opts);
  else box.append(h("div", { class: "pending" }, icon("clock"), h("span", { text: "Loading…" })));
  call("vpn_options").then((o) => { S.vpn.opts = o || {}; draw(S.vpn.opts); })
    .catch((e) => box.replaceChildren(errLine(e.message)));
  return box;
}

// ---------------------------------------------------------------- start

async function refresh() {
  if (S.locked) return;
  S.ov = await call("overview");
  applyTheme(S.ov.settings.theme);
  renderRoute(S.ov.status);
  if (S.open && !conv(S.open)) home();
  else renderRail();
  // The open conversation's header (its timer may have changed).
  const head = S.main && document.querySelector("#main .chat > .chat-head");
  if (head && conv(S.open)) head.replaceWith(header(conv(S.open)));
}

async function start() {
  const vault = await call("vault_state").catch(() => null);
  if (vault && vault.waiting) { unlockScreen(); return; }
  document.addEventListener("keydown", wipeKey);
  document.getElementById("new-btn").append(icon("plus"));
  document.getElementById("settings-btn").append(icon("gear"));
  document.getElementById("new-btn").addEventListener("click", newMenu);
  document.getElementById("settings-btn").addEventListener("click", settingsSheet);
  const lockBtn = h("button", { class: "icon-btn", id: "lock-btn", title: `Lock now (${MAC ? "⌘L" : "Ctrl+L"})`, "aria-label": "Lock now", hidden: true, onclick: lockNow }, icon("lock"));
  document.getElementById("settings-btn").before(lockBtn);
  lockState();
  for (const ev of ["keydown", "pointerdown", "pointermove", "wheel", "touchstart"]) {
    document.addEventListener(ev, touched, { capture: true, passive: true });
  }
  document.getElementById("route").addEventListener("click", settingsSheet);
  document.getElementById("search").addEventListener("input", (e) => { S.filter = e.target.value; searchMessages(); renderRail(); });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); document.getElementById("search").focus(); }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") { e.preventDefault(); newMenu(); }
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === "l" && S.lockable && !S.locked) { e.preventDefault(); lockNow(); }
  });
  window.addEventListener("focus", () => { if (S.open && !S.open.startsWith("x:")) call("mark_read", { conv: S.open }); });

  await listen("msg", (e) => { if (!S.locked) onMsg(e.payload); });
  await listen("locked", (e) => lockView(e.payload.count));
  await listen("convs", () => refresh());
  await listen("gone", (e) => onGone(e.payload));
  await listen("status", (e) => { if (S.ov) S.ov.status = e.payload; renderRoute(e.payload); });
  await listen("toast", (e) => toast(e.payload));
  await listen("job", (e) => {
    const ev = e.payload;
    const fn = S.jobs.get(ev.id);
    if (fn) fn(ev);
    else shareEvent(ev);
    if (ev.state === "done" || ev.state === "error") {
      const live = `x:${ev.id}`;
      if (S.live.has(live)) {
        endLive(live);
        if (ev.state === "error") toast(ev.error, true);
      }
      S.jobs.delete(ev.id);
      if (S.tray.has(ev.id) && ev.state === "error") { trayDrop(ev.id); toast(ev.error, true); }
    }
  });
  await listen("vpn-events", (e) => vpnEvents(e.payload));
  await listen("vpn-changed", () => { vpnPoll(); blockedCheck(); });
  await listen("kill-switch", (e) => renderBlocked(e.payload));
  await listen("kill-switch-off", () => { if (S.blocked) liftSheet(); });
  blockedCheck();
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && S.th && !document.querySelector(".layer, .lightbox")) closeThread();
  });
  await refresh();
  if (S.ov.history_problem) toast(S.ov.history_problem, true);
  setupRail();
  home();
  setupDrop();
  vpnPoll();
  setInterval(() => { if (S.open !== "vpn" && !S.locked) vpnPoll(); }, 5000);
  livePoll();
  setInterval(() => { if (!S.locked) livePoll(); }, 3000);
}

// ---------------------------------------------------------------- agent computers

// An agent's computer (cloak code's or `cloak mcp`'s computer tool) shows
// in the rail while it runs: watch its screen live, pause the agent, take
// over with your own clicks and keys.
const LIVE = { list: [], els: new Map(), view: null };

// Browser key names as the computer's (xdotool's).
const KEYS = {
  Enter: "Return", Backspace: "BackSpace", Tab: "Tab", Escape: "Escape", Delete: "Delete",
  ArrowLeft: "Left", ArrowRight: "Right", ArrowUp: "Up", ArrowDown: "Down",
  Home: "Home", End: "End", PageUp: "Page_Up", PageDown: "Page_Down", " ": "space",
};

async function livePoll() {
  let list = [];
  try { list = (await call("live_list")) || []; } catch { list = []; }
  LIVE.list = list;
  const box = document.getElementById("jobs");
  const ids = new Set(list.map((e) => "computer:" + e.id));
  for (const [id, el] of LIVE.els) if (!ids.has(id)) { el.remove(); LIVE.els.delete(id); }
  for (const e of list) {
    const id = "computer:" + e.id;
    if (LIVE.els.has(id)) continue;
    const el = h("div", { class: "job computer" }, h("i", { class: "dot" }),
      h("div", { class: "what", title: `${e.agent}\n${e.label}` }, h("b", { text: `${e.agent}: a computer` }), h("span", { text: e.label })),
      h("button", { text: "Watch", "aria-label": "Watch: " + e.label, onclick: () => liveSheet(e) }));
    LIVE.els.set(id, el);
    box.append(el);
  }
}

function liveKey(e) {
  const mods = [];
  if (e.ctrlKey) mods.push("ctrl");
  if (e.altKey) mods.push("alt");
  if (e.metaKey) mods.push("super");
  if (e.key.length === 1 && !mods.length) return { type: "text", text: e.key };
  let name = KEYS[e.key] || (/^F\d{1,2}$/.test(e.key) ? e.key : e.key.length === 1 ? e.key.toLowerCase() : null);
  if (!name || ["Control", "Alt", "Meta", "Shift"].includes(e.key)) return null;
  if (e.shiftKey && e.key.length !== 1) mods.push("shift");
  return { type: "key", keys: [...mods, name].join("+") };
}

function liveSheet(ep) {
  let paused = false, takeover = false, info = null;
  const img = h("img", { class: "live-screen", alt: "The agent's screen", draggable: "false" });
  const state = h("div", { class: "live-state", role: "status" });
  const last = h("div", { class: "live-last" });
  const pauseBtn = h("button", { class: "btn", onclick: () => setPaused(!paused) });
  const takeBtn = h("button", { class: "btn", onclick: () => setTakeover(!takeover) });
  const showState = () => {
    state.replaceChildren(icon(paused ? "pause" : "play"),
      h("span", { text: paused ? "Paused: the agent waits" : "The agent is working" }));
    pauseBtn.replaceChildren(icon(paused ? "play" : "pause"), paused ? " Resume" : " Pause");
    takeBtn.textContent = takeover ? "Stop taking over" : "Take over";
    takeBtn.classList.toggle("primary", takeover);
    img.classList.toggle("taking", takeover);
  };
  const setPaused = (p) => { call("live_pause", { paused: p }).catch((e) => toast(e.message, true)); };
  const setTakeover = (t) => {
    takeover = t;
    // Taking over pauses the agent: two pairs of hands on one mouse
    // never end well.
    if (t && !paused) setPaused(true);
    showState();
    if (t) img.focus();
  };
  const at = (e) => {
    const r = img.getBoundingClientRect();
    const w = info ? info.width : img.naturalWidth, hh = info ? info.height : img.naturalHeight;
    return { x: Math.round((e.clientX - r.left) * w / r.width), y: Math.round((e.clientY - r.top) * hh / r.height) };
  };
  const input = (event) => call("live_input", { event }).catch((e) => toast(e.message, true));
  img.tabIndex = 0;
  img.addEventListener("click", (e) => { if (takeover) input({ type: "click", ...at(e), button: "left", count: e.detail >= 2 ? 2 : 1 }); });
  img.addEventListener("contextmenu", (e) => { if (takeover) { e.preventDefault(); input({ type: "click", ...at(e), button: "right" }); } });
  img.addEventListener("wheel", (e) => {
    if (!takeover) return;
    e.preventDefault();
    input({ type: "scroll", ...at(e), dy: Math.sign(e.deltaY) * Math.max(1, Math.round(Math.abs(e.deltaY) / 100)), dx: Math.sign(e.deltaX) });
  }, { passive: false });
  img.addEventListener("keydown", (e) => {
    if (!takeover || e.key === "Escape") return;
    const k = liveKey(e);
    if (k) { e.preventDefault(); e.stopPropagation(); input(k); }
  });
  let off = null;
  sheet((s) => {
    s.card.classList.add("live");
    s.show(
      h("h2", { text: ep.label }),
      h("p", { class: "help", text: `${ep.agent} drives it. ${ep.kind === "real" ? "This is your own screen." : "A sandboxed desktop of its own: nothing here is your own screen."}` }),
      h("div", { class: "live-frame" }, img),
      h("div", { class: "live-bar" }, state, last),
      h("div", { class: "foot" }, takeBtn, pauseBtn, h("button", { class: "btn", text: "Close", onclick: s.close })),
    );
    showState();
    listen("live", (e) => {
      const m = e.payload;
      if (m.id !== ep.id) return;
      if (m.type === "info") info = m;
      else if (m.type === "frame") {
        img.src = `data:${m.media_type};base64,${m.data}`;
        if (m.paused !== paused) { paused = m.paused; showState(); }
        last.textContent = m.last ? `Last: ${m.last}` : "";
      } else if (m.type === "state") { paused = m.paused; showState(); }
      else if (m.type === "error") toast(m.message, true);
      else if (m.type === "closed") { state.replaceChildren(icon("alert"), h("span", { text: "It stopped" })); livePoll(); }
    }).then((u) => { off = u; });
    call("live_watch", { id: ep.id }).catch((e) => { toast(e.message, true); s.close(); });
  }, { wide: true, focus: false, onclose: () => { if (off) off(); call("live_close"); } });
}

start().catch((e) => toast(String(e.message || e), true));
