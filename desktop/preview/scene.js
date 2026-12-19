// Puts the preview in a given state: index.html#chat, #group, #code, ...
"use strict";

// The kill switch blocking the internet (the banner).
function blockedMock(kind) {
  // What the real app sees: held, the VPN is off; can't connect, it runs
  // with its profiles in error. The relay can't be reached either way.
  const why = "no server answered: handshake timed out (mullvad, 3 tries)";
  if (kind === "held") window.MOCK_VPN = "off"; else window.MOCK_VPN_ERROR = why;
  S.ov.status = { route: "offline", note: "", vpn_ready: true };
  window.MOCK_BLOCKED = {
    kind, why: kind === "held" ? null : "no server answered: handshake timed out (mullvad, 3 tries)", platform: "linux",
    commands: [["Start the VPN", "sudo cloak up"], ["Turn the kill switch off (traffic then goes out directly)", "sudo cloak down"],
      ...(kind === "held" ? [] : [["See what's wrong", "sudo cloak status"]]),
      ["Everything about it, offline", "cloak help kill-switch"],
      ["If cloak itself won't run", "sudo nft delete table inet cloak_vpn"], ["If cloak itself won't run", "sudo umount /etc/resolv.conf"],
      ["If cloak itself won't run", "sudo systemctl disable --now cloak-vpn.service cloak-vpn-killswitch.service"]],
    help_file: "/etc/cloak/KILL-SWITCH-HELP.txt",
  };
  vpnPoll().then(blockedCheck);
}

const SCENES = {
  "kill-switch": () => blockedMock("held"),
  "kill-switch-chat": () => { blockedMock("not-connected"); openConv("g:team"); },
  "kill-switch-daylight": () => { applyTheme("daylight"); blockedMock("held"); setTimeout(() => vpnView(), 100); },
  "kill-switch-contrast": () => { applyTheme("contrast"); blockedMock("not-connected"); },
  "kill-switch-lift": () => { blockedMock("held"); setTimeout(() => liftSheet(), 200); },
  "kill-switch-commands": () => { blockedMock("held"); setTimeout(() => commandsSheet(), 200); },
  direct: () => { S.ov.status = { route: "direct", note: "", vpn_ready: false }; renderRoute(S.ov.status); setTimeout(() => settingsSheet(), 100); },
  cyberwave: () => { applyTheme("cyberwave"); openConv("g:team"); setTimeout(() => openThread("draftmsg"), 300); },
  "cyberwave-home": () => applyTheme("cyberwave"),
  "cyberwave-vpn": () => { applyTheme("cyberwave"); setTimeout(() => vpnView(), 100); },
  diva: () => { applyTheme("diva"); openConv("c:" + MOCK.sam); },
  "diva-home": () => applyTheme("diva"),
  terminal: () => { applyTheme("terminal"); openConv("g:team"); },
  deepsea: () => { applyTheme("deepsea"); openConv("c:" + MOCK.sam); },
  ember: () => { applyTheme("ember"); setTimeout(() => vpnView(), 100); },
  lavender: () => { applyTheme("lavender"); openConv("g:team"); },
  mint: () => { applyTheme("mint"); openConv("c:" + MOCK.sam); },
  "theme-picker": () => settingsSheet(),
  home: () => {},
  thread: () => { openConv("g:team"); setTimeout(() => openThread("draftmsg"), 300); },
  vpn: () => setTimeout(() => vpnView(), 100),
  "vpn-hosts": () => { S.vpn.tab = "hosts"; setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); }, 100); },
  "vpn-lists": () => { S.vpn.tab = "lists"; setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); }, 100); },
  "vpn-rules": () => { S.vpn.tab = "rules"; setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); }, 100); },
  "vpn-rule": () => { S.vpn.tab = "rules"; setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); setTimeout(() => ruleSheet(S.vpn.info.status, S.vpn.info.status.rules[1], () => {}), 300); }, 100); },
  "vpn-advanced": () => { S.vpn.tab = "advanced"; setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); }, 100); },
  "vpn-options": () => {
    window.MOCK_CONFIGURED = [["mullvad", "Mullvad"], ["ivpn", "IVPN"], ["proton", "Proton VPN"]];
    window.MOCK_OPTIONS = { entry: "mullvad:se", obfuscate: "tcp" };
    S.vpn.tab = "advanced";
    setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); setTimeout(() => document.querySelector(".vopts").scrollIntoView(), 300); }, 100);
  },
  "vpn-options-one": () => { S.vpn.tab = "advanced"; setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); setTimeout(() => document.querySelector(".vopts").scrollIntoView(), 300); }, 100); },
  "vpn-options-mixed": () => {
    window.MOCK_CONFIGURED = [["mullvad", "Mullvad"], ["nordvpn", "NordVPN"]];
    S.vpn.tab = "advanced";
    setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); setTimeout(() => document.querySelector(".vopts").scrollIntoView(), 300); }, 100);
  },
  leaks: () => setTimeout(() => { vpnView(); setTimeout(leakCheck, 200); }, 100),
  "leaks-wait": () => { window.MOCK_LEAKS_WAIT = true; setTimeout(() => { vpnView(); setTimeout(leakCheck, 200); }, 100); },
  "no-fs": () => openConv("c:" + MOCK.jo),
  fleeting: () => openConv("c:" + MOCK.jo),
  timer: () => { openConv("c:" + MOCK.jo); setTimeout(() => timerSheet(conv("c:" + MOCK.jo)), 200); },
  "timer-set": () => { openConv("g:team"); setTimeout(() => call("set_timer", { conv: "g:team", secs: 3600 }).then(refresh), 300); },
  gone: () => { openConv("c:" + MOCK.jo); setTimeout(() => MOCK.emit("gone", { conv: "c:" + MOCK.jo, ids: ["soon"] }), 400); },
  "settings-identity": () => { settingsSheet(); setTimeout(() => { const s = document.querySelector(".sheet"); s.scrollTop = s.scrollHeight; }, 300); },
  backup: () => backupSheet(),
  "backup-done": () => {
    backupSheet();
    setTimeout(() => {
      const [a, b] = document.querySelectorAll(".sheet input[type=password]");
      a.value = b.value = "correct horse battery";
      document.querySelector(".sheet .foot .primary").click();
    }, 200);
  },
  restore: () => restoreSheet(),
  "restore-confirm": () => {
    restoreSheet();
    setTimeout(async () => {
      document.querySelector(".sheet .drop-zone").click();
      await new Promise((r) => setTimeout(r, 50));
      document.querySelector(".sheet input[type=password]").value = "nope";
      document.querySelector(".sheet .foot .primary").click();
      setTimeout(() => document.querySelector(".sheet .foot .danger").click(), 200);
    }, 200);
  },
  "vpn-off": () => { window.MOCK_VPN = "off"; setTimeout(() => vpnView(), 100); },
  "vpn-off-lists": () => { window.MOCK_VPN = "off"; S.vpn.tab = "lists"; setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); }, 100); },
  "vpn-off-advanced": () => { window.MOCK_VPN = "off"; S.vpn.tab = "advanced"; setTimeout(() => { vpnView(); S.vpn.configure = true; drawVpn(); }, 100); },
  "vpn-none": () => { window.MOCK_VPN = "none"; setTimeout(() => vpnView(), 100); },
  "vpn-locked": () => { window.MOCK_VPN = "locked"; setTimeout(() => vpnView(), 100); },
  "vpn-setup": () => { window.MOCK_VPN = "none"; setTimeout(async () => { await vpnPoll(); vpnSetup(S.vpn.info); }, 100); },
  "vpn-form": () => { window.MOCK_VPN = "none"; setTimeout(async () => { await vpnPoll(); vpnSetup(S.vpn.info); setTimeout(() => document.querySelector(".provider").click(), 100); }, 100); },
  "vpn-detail": () => setTimeout(() => { vpnView(); setTimeout(() => document.querySelectorAll(".ev")[1].click(), 400); }, 100),
  search: () => setTimeout(() => { const s = document.getElementById("search"); s.value = "draft"; s.dispatchEvent(new Event("input")); }, 100),
  dusk: () => { applyTheme("dusk"); openThread && openConv("g:team"); setTimeout(() => openThread("draftmsg"), 300); },
  aurora: () => { applyTheme("aurora"); setTimeout(() => vpnView(), 100); },
  daylight: () => { applyTheme("daylight"); openConv("c:" + MOCK.sam); },
  "daylight-vpn": () => { applyTheme("daylight"); setTimeout(() => vpnView(), 100); },
  contrast: () => { applyTheme("contrast"); openConv("g:team"); },
  "daylight-settings": () => { applyTheme("daylight"); settingsSheet(); },
  glyphs: () => {
    const row = h("div", { style: "display:flex;gap:28px;padding:60px;background:#17143a;border-radius:24px" },
      ...EMOJI.map((e) => { const g = emoji(e); g.style.cssText = "width:96px;height:96px"; return g; }));
    document.getElementById("main").replaceChildren(h("div", { style: "display:grid;place-items:center" }, row));
  },
  chat: () => openConv("c:" + MOCK.sam),
  react: () => {
    openConv("c:" + MOCK.sam);
    setTimeout(() => { const rows = document.querySelectorAll(".row"); rows[rows.length - 3].classList.add("hovered"); }, 400);
  },
  lightbox: () => { openConv("c:" + MOCK.sam); setTimeout(() => lightbox("sample-city.jpg", "night-shift.jpg"), 300); },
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
    setTimeout(() => MOCK.emit("job", { id: MOCK.nextJob() - 1, state: "paired", key: MOCK.key("f0"), safety: "41907 22815 63047 90126 18273 64519 02938 47710", known: null }), 300);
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
  long: () => openConv("c:" + MOCK.alex),
  "long-react": () => {
    openConv("c:" + MOCK.alex);
    setTimeout(() => { const r = document.querySelector(".row"); r.classList.add("hovered"); placePicker(r, document.querySelector(".timeline")); }, 400);
  },
  "empty-rail": () => { window.MOCK_EMPTY = true; refresh().then(home); },
  "search-none": () => { const s = document.getElementById("search"); s.value = "zed"; s.dispatchEvent(new Event("input")); },
  "join-fail": () => { window.MOCK_JOIN_FAIL = true; join("4-wrong-code"); },
  "scrolled": () => {
    openConv("c:" + MOCK.sam);
    setTimeout(() => { const t = document.querySelector(".timeline"); t.style.scrollBehavior = "auto"; t.scrollTop = 0; t.dispatchEvent(new Event("scroll")); }, 400);
  },
  toasts: () => {
    toast("Copied the code");
    toast("Couldn't reach the relay. Check your connection; cloak keeps trying.", true);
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
