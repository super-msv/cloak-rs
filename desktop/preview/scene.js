// Puts the preview in a given state: index.html#chat, #group, #code, ...
"use strict";

const SCENES = {
  home: () => {},
  chat: () => openConv("c:" + MOCK.sam),
  group: () => openConv("g:team"),
  empty: () => openConv("c:" + MOCK.key("d9")),
  code: () => codeOpen("files", { paths: ["/home/you/plans-final.pdf"] }),
  progress: () => {
    codeOpen("files", { paths: ["/home/you/plans-final.pdf"] });
    setTimeout(() => {
      const id = MOCK.nextJob() - 1;
      MOCK.emit("job", { id, state: "connected" });
      MOCK.emit("job", { id, state: "progress", done: 1_400_000, total: 2_412_000 });
    }, 300);
  },
  sent: () => {
    codeOpen("files", { paths: ["/home/you/plans-final.pdf"] });
    setTimeout(() => MOCK.emit("job", { id: MOCK.nextJob() - 1, state: "done" }), 300);
  },
  pair: () => {
    codeOpen("pair");
    setTimeout(() => MOCK.emit("job", { id: MOCK.nextJob() - 1, state: "paired", key: MOCK.key("f0"), safety: "41907 22815 63047 90126", known: null }), 300);
  },
  offer: () => join("7-otter-tulip"),
  "offer-share": () => { window.MOCK_OFFER = "share"; join("7-otter-tulip"); },
  "offer-device": () => { window.MOCK_OFFER = "device"; join("7-otter-tulip"); },
  live: () => {
    startLive(900, "x:900", "Chat otter tulip");
    setTimeout(() => {
      const t = Math.floor(Date.now() / 1000);
      MOCK.emit("msg", { conv: "x:900", msg: { id: "a", at: t - 30, mine: false, from: "them", kind: "text", text: "hey, it's me. got your code" }, unread: true });
      MOCK.emit("msg", { conv: "x:900", msg: { id: "b", at: t - 10, mine: true, from: "you", kind: "text", text: "great, can you see this?" }, unread: false });
    }, 200);
  },
  "new-group": () => newGroup(),
  "group-info": () => { openConv("g:team"); setTimeout(() => groupSheet(conv("g:team")), 200); },
  contact: () => { openConv("c:" + MOCK.sam); setTimeout(() => contactSheet(conv("c:" + MOCK.sam)), 200); },
  share: () => shareSheet(),
  seal: () => sealSheet(),
  settings: () => settingsSheet(),
  devices: () => devicesSheet(),
  new: () => newMenu(),
  drop: () => { openConv("c:" + MOCK.sam); setTimeout(() => MOCK.drag({ payload: { type: "enter", paths: [] } }), 200); },
  tray: () => {
    trayPut(501, "Sharing port 3000", "with sam");
    trayPut(502, "Waiting for jo's port", "until they share one", true);
    toast("They're connected: port 3000 is shared.");
  },
  error: () => {
    toast("Not sent: couldn't reach the relay", true);
    join("7-otter-tulip");
  },
};

// ?still: every animation at its end, for screenshots.
if (location.search.includes("still")) {
  const st = document.createElement("style");
  st.textContent = "*,*::before,*::after{animation-delay:0s!important;animation-duration:0s!important;transition:none!important}";
  document.head.append(st);
}

setTimeout(() => {
  const name = decodeURIComponent(location.hash.slice(1)) || "home";
  (SCENES[name] || SCENES.home)();
}, 150);
