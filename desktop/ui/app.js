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

function toast(text, bad) {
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
  last: null,          // last message shown (for grouping)
  filter: "",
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
  if (!all.length && q) {
    nav.append(h("div", { class: "convs-empty quiet", text: `Nothing matches “${S.filter.trim()}”.` }));
  } else if (!all.length) {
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
  movePill(false);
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
  b.dataset.route = st.route;
  const text = {
    vpn: "Through your VPN",
    direct: S.ov && S.ov.settings.vpn && !st.vpn_ready ? "Direct: no VPN set up" : "Direct to the relay",
    connecting: "Connecting",
    offline: "Can't reach the relay",
  }[st.route] || st.route;
  b.lastElementChild.textContent = text;
  b.title = st.note || "";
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
  S.open = null;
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
  S.open = id;
  S.rows.clear();
  S.last = null;
  if (c.unread) { c.unread = 0; call("mark_read", { conv: id }); }
  renderRail();
  if (changed) movePill(true);

  const tl = h("div", { class: "timeline" }, h("div", { class: "spacer" }), intro(c));
  const jump = h("button", { class: "jump", title: "Jump to the newest", "aria-label": "Jump to the newest message", tabindex: "-1",
    onclick: () => { tl.scrollTop = tl.scrollHeight; } }, icon("send"));
  S.stuck = true;
  tl.addEventListener("scroll", () => {
    S.stuck = tl.scrollHeight - tl.scrollTop - tl.clientHeight < 140;
    jump.classList.toggle("on", !S.stuck);
    jump.tabIndex = S.stuck ? -1 : 0;
  }, { passive: true });
  tl.addEventListener("mouseover", (e) => {
    const r = e.target.closest && e.target.closest(".row");
    if (r && r !== tl.lastPicked) { tl.lastPicked = r; placePicker(r, tl); }
  });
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
    try { await call("send_text", { conv: id, text }); }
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

  const view = h("section", { class: "chat view-in" }, header(c), h("div", { class: "tl-wrap" }, tl, jump), h("div", { class: "composer" }, box, note(c)));
  document.getElementById("main").replaceChildren(view);

  const msgs = c.kind === "live" ? (S.live.get(id).msgs || []) : await call("history", { conv: id });
  if (S.open !== id) return;
  for (const m of msgs) addRow(tl, m, c, false);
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

function addRow(tl, m, c, animate) {
  const existing = S.rows.get(m.id);
  if (existing) {
    const before = new Set([...existing.querySelectorAll(".react")].map((p) => p.dataset.k));
    const after = new Set((m.reactions || []).map((r) => r.emoji));
    const changed = new Set();
    for (const e of after) {
      const k = e + (m.reactions || []).filter((r) => r.emoji === e).length;
      if (!before.has(k)) changed.add(k);
    }
    const fresh = row(m, c, existing.classList.contains("first"), changed);
    for (const k of ["hovered", "pick-above", "pick-below"]) if (existing.classList.contains(k)) fresh.classList.add(k);
    if (!existing.classList.contains("last")) fresh.classList.remove("last");
    existing.replaceWith(fresh);
    S.rows.set(m.id, fresh);
    return;
  }
  const prev = S.last;
  if (!prev || dayName(prev.at) !== dayName(m.at)) tl.append(h("div", { class: "day", text: dayName(m.at) }));
  if (m.kind === "system") {
    const el = h("div", { class: "sys", text: m.text });
    tl.append(el);
    S.rows.set(m.id, el);
    S.last = m;
    return;
  }
  const first = !prev || prev.kind === "system" || prev.mine !== m.mine || prev.from !== m.from || m.at - prev.at > 300 || dayName(prev.at) !== dayName(m.at);
  if (!first) {
    const p = S.rows.get(prev.id);
    if (p) p.classList.remove("last");
  }
  const el = row(m, c, first);
  if (animate && !reduced) el.classList.add("enter");
  tl.append(el);
  S.rows.set(m.id, el);
  S.last = m;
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

function picker(m) {
  const mine = myReaction(m);
  return h("div", { class: "picker", role: "toolbar", "aria-label": "React" },
    ...EMOJI.map((e) => h("button", { class: e === mine ? "on" : "", "aria-label": "React " + e, onclick: () => react(m, e) }, emoji(e))));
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

function row(m, c, first, fresh) {
  const el = h("div", { class: "row last" + (m.mine ? " mine" : "") + (first ? " first" : "") + (m.state === "failed" ? " failed" : "") + (m.state === "waiting" ? " waiting" : ""), style: hues(m.from) });
  if (first && !m.mine && (c.kind === "group")) el.append(h("div", { class: "from", text: m.from }));
  if (m.kind === "file" && m.file && m.file.path && MEDIA.test(m.file.path) && m.state !== "failed") el.append(mediaCard(m));
  else if (m.kind === "file") el.append(fileCard(m));
  else el.append(h("div", { class: "bubble", text: m.text, ondblclick: () => canReact(m, c) && react(m, "❤️") }));
  if (canReact(m, c)) el.append(picker(m));
  const r = reactions(m, fresh);
  if (r) el.append(r);
  const meta = h("div", { class: "meta" }, clock(m.at));
  if (m.mine) {
    if (m.state === "sending") meta.append(icon("clock"));
    else if (m.state === "waiting") meta.append(h("span", { text: c.kind === "group" ? "Waiting for them to come online" : `Waiting for ${c.name} to come online` }));
    else if (m.state === "failed") meta.append(h("span", { class: "failed" }, icon("alert"), "Not sent"));
    else meta.append(icon("check", "sent-mark"));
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
    const tl = document.querySelector(".timeline");
    if (tl) {
      const near = S.stuck;
      addRow(tl, msg, conv(id), true);
      if (near || msg.mine) tl.scrollTop = tl.scrollHeight;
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
      foot.append(h("button", { class: "btn primary", text: "Open", onclick: () => { call("open_file", { path: ev.path }); s.close(); } }));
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
  sheet((s) => {
    const code = h("input", { class: "input", placeholder: "7-otter-tulip" });
    s.show(h("h2", { text: "Your devices" }),
      h("p", { class: "lede", text: S.ov.me.linked
        ? "This identity is linked: messages left for you go to every device, and each shows them once."
        : "Be you on another computer too: same identity, same contacts." }),
      h("div", { class: "field" }, h("label", { text: "Link another device to this one" }),
        h("div", {}, h("button", { class: "btn", onclick: () => { s.close(); codeOpen("device"); } }, icon("devices"), "Get a code")),
        h("div", { class: "help", text: "Then type that code in cloak on the other device." })),
      h("div", { class: "field" }, h("label", { text: "Or make this device one of yours" }), code,
        h("div", { class: "help", text: "Type the code from your other device. This device's own identity and contacts are replaced." })),
      h("div", { class: "foot" }, h("button", { class: "btn primary", text: "Use code", onclick: () => { s.close(); join(code.value); } })));
  });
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
      ? "Hides your address from the relay, using the VPN you set up with `cloak setup`."
      : "Set up a VPN first with `cloak setup`: until then the relay sees your address (never your content).";
    s.show(h("h2", { text: "Settings" }),
      h("div", { class: "section", text: "Privacy" }),
      h("div", { class: "panel" },
        toggle("vpn", "Connect through your VPN", vpnText),
        toggle("notify", "Notifications", "Say who sent something when the window is in the background, never what."),
        toggle("history", "Keep history on this device", "Off: conversations are forgotten when you quit.")),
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
      h("div", { class: "field" }, h("label", { text: "Devices" }),
        h("div", {}, h("button", { class: "btn small", onclick: () => { s.close(); devicesSheet(); } }, icon("devices"), "Link another device")),
        h("div", { class: "help", text: S.ov.me.linked ? "This identity is linked to more than one device." : "Use this identity on another computer too." })),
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

// ---------------------------------------------------------------- start

async function refresh() {
  S.ov = await call("overview");
  renderRoute(S.ov.status);
  if (S.open && !conv(S.open)) home();
  else renderRail();
}

async function start() {
  document.getElementById("new-btn").append(icon("plus"));
  document.getElementById("settings-btn").append(icon("gear"));
  document.getElementById("new-btn").addEventListener("click", newMenu);
  document.getElementById("settings-btn").addEventListener("click", settingsSheet);
  document.getElementById("route").addEventListener("click", settingsSheet);
  document.getElementById("search").addEventListener("input", (e) => { S.filter = e.target.value; renderRail(); });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); document.getElementById("search").focus(); }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") { e.preventDefault(); newMenu(); }
  });
  window.addEventListener("focus", () => { if (S.open && !S.open.startsWith("x:")) call("mark_read", { conv: S.open }); });

  await listen("msg", (e) => onMsg(e.payload));
  await listen("convs", () => refresh());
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
  await refresh();
  home();
  setupDrop();
}

start().catch((e) => toast(String(e.message || e), true));
