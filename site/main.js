// cloak site: motion and the little demos. No dependencies, no requests.
(() => {
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  // ?still (no .js class): everything shown at once, for screenshots.
  const calm = still || !document.documentElement.classList.contains("js");
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const sleep = (ms) => new Promise((r) => setTimeout(r, still ? 0 : ms));
  const pick = (a) => a[Math.floor(Math.random() * a.length)];
  const GLYPHS = "!<>-_\\/[]{}=+*^?#%&$01ABCDEFXZ";
  const RGB = { cyan: [0, 236, 255], blue: [79, 124, 255], violet: [168, 85, 247], magenta: [255, 46, 214], rose: [251, 80, 120], ink: [232, 230, 255] };
  const rgba = (c, a) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;
  const mix = (a, b, k) => a.map((v, i) => Math.round(v + (b[i] - v) * k));

  // Run a canvas loop only while it is on screen.
  const whileVisible = (el, frame) => {
    let on = false, last = 0;
    new IntersectionObserver(([e]) => { on = e.isIntersecting; if (on) requestAnimationFrame(loop); }).observe(el);
    const loop = (now) => {
      if (!on || document.hidden) { last = 0; if (on) requestAnimationFrame(loop); return; }
      const dt = last ? Math.min(64, now - last) : 16; last = now;
      frame(dt, now);
      requestAnimationFrame(loop);
    };
  };

  // ---------------------------------------------------------------- header, progress
  const header = $(".site-header");
  const progress = $(".progress");
  const onScroll = () => {
    header.classList.toggle("scrolled", scrollY > 12);
    const max = document.documentElement.scrollHeight - innerHeight;
    progress.style.setProperty("--p", max > 0 ? scrollY / max : 0);
  };
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  // ---------------------------------------------------------------- reveals
  const io = new IntersectionObserver(
    (entries) => entries.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }),
    { threshold: 0.15, rootMargin: "0px 0px -6% 0px" },
  );
  $$("[data-reveal]").forEach((el) => io.observe(el));

  // ---------------------------------------------------------------- headlines decode into place
  // Each letter is noise until its turn, left to right; the spans inside stay put.
  const decode = (el) => {
    el.classList.add("lit");
    if (calm) return;
    el.classList.add("ignite");
    const nodes = [];
    const walk = (n) => n.childNodes.forEach((c) => (c.nodeType === 3 ? nodes.push({ n: c, text: c.textContent }) : walk(c)));
    walk(el);
    const total = nodes.reduce((s, x) => s + x.text.length, 0);
    const rate = Math.min(34, 850 / Math.max(1, total)), lead = 90, start = performance.now();
    let lastSwap = 0;
    const step = (now) => {
      const t = now - start;
      if (now - lastSwap < 45 && t < lead + total * rate) return requestAnimationFrame(step);
      lastSwap = now;
      let i = 0, done = true;
      for (const x of nodes) {
        let out = "";
        for (const ch of x.text) {
          if (/\s/.test(ch) || t >= lead + i * rate) out += ch;
          else { out += pick(GLYPHS); done = false; }
          i++;
        }
        x.n.textContent = out;
      }
      if (!done) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };
  const decIO = new IntersectionObserver(
    (entries) => entries.forEach((e) => { if (e.isIntersecting) { decIO.unobserve(e.target); decode(e.target); } }),
    { threshold: 0.4 },
  );
  $$("[data-decode]").forEach((h) => {
    h.setAttribute("aria-label", h.textContent.replace(/\s+/g, " ").trim());
    decIO.observe(h);
  });

  // ---------------------------------------------------------------- now and then: a tube stutters, a frame tears
  if (!calm) {
    const inView = (el) => { const r = el.getBoundingClientRect(); return r.bottom > 0 && r.top < innerHeight; };
    const stutter = () => {
      const lit = $$(".lit [class*='neon-'], .lit em, .claim b").filter(inView);
      if (lit.length) {
        const el = pick(lit);
        el.classList.add("stutter");
        setTimeout(() => el.classList.remove("stutter"), 70);
        if (Math.random() < 0.5) setTimeout(() => { el.classList.add("stutter"); setTimeout(() => el.classList.remove("stutter"), 50); }, 140);
      }
      setTimeout(stutter, 1800 + Math.random() * 3500);
    };
    setTimeout(stutter, 2500);
    const tear = () => {
      const heads = $$(".lit").filter(inView);
      if (heads.length && !document.hidden) {
        const h = pick(heads);
        h.classList.add("glitch");
        setTimeout(() => h.classList.remove("glitch"), 340);
        for (let k = 0; k < 2 + Math.floor(Math.random() * 2); k++) {
          const t = document.createElement("div");
          t.className = "tear";
          t.style.setProperty("--y", `${Math.random() * 100}%`);
          t.style.setProperty("--h", `${6 + Math.random() * 50}px`);
          t.style.setProperty("--x", `${(Math.random() - 0.5) * 60}px`);
          document.body.append(t);
          setTimeout(() => t.remove(), 90 + Math.random() * 120);
        }
      }
      setTimeout(tear, 6000 + Math.random() * 7000);
    };
    setTimeout(tear, 4000);
  }

  // ---------------------------------------------------------------- the hero's HUD readouts
  const clockEl = $("[data-clock]"), hexEl = $("[data-hex]");
  if (clockEl && hexEl) {
    const t0 = performance.now();
    const hex = () => Array.from({ length: 12 }, () => pick("0123456789abcdef")).join("");
    const sig = ["||||", "||||", "|||.", "||..", "||||"];
    let n = 0;
    const tick = () => {
      const s = (performance.now() - t0) / 1000;
      clockEl.textContent = `T+${s.toFixed(2).padStart(5, "0")}  SIG ${n % 7 ? sig[0] : pick(sig)}`;
      if (n++ % 3 === 0) hexEl.textContent = `CLOAK // ${hex()}`;
    };
    hexEl.textContent = `CLOAK // ${hex()}`;
    if (!calm) setInterval(tick, 80);
  }

  // ---------------------------------------------------------------- panels follow the pointer
  addEventListener("pointermove", (e) => {
    const p = e.target.closest?.(".panel");
    if (!p) return;
    const r = p.getBoundingClientRect();
    p.style.setProperty("--mx", `${e.clientX - r.left}px`);
    p.style.setProperty("--my", `${e.clientY - r.top}px`);
  }, { passive: true });

  // ---------------------------------------------------------------- copy buttons
  $$("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = "Copied"; b.classList.add("done"); }
    catch { b.textContent = "Select it"; }
    setTimeout(() => { b.textContent = "Copy"; b.classList.remove("done"); }, 1600);
  }));

  // ---------------------------------------------------------------- the globe: every connection leaves from a different city
  const canvas = $("#exits");
  if (canvas) {
    const ctx = canvas.getContext("2d");
    const CITIES = [
      ["ZURICH", "CH", 47.4, 8.5], ["SINGAPORE", "SG", 1.35, 103.8], ["REYKJAVIK", "IS", 64.1, -21.9], ["TORONTO", "CA", 43.7, -79.4],
      ["STOCKHOLM", "SE", 59.3, 18.1], ["TOKYO", "JP", 35.7, 139.7], ["AMSTERDAM", "NL", 52.4, 4.9], ["SAO PAULO", "BR", -23.5, -46.6],
      ["HELSINKI", "FI", 60.2, 24.9], ["NEW YORK", "US", 40.7, -74.0], ["BUCHAREST", "RO", 44.4, 26.1], ["JOHANNESBURG", "ZA", -26.2, 28.0],
      ["OSLO", "NO", 59.9, 10.8], ["LISBON", "PT", 38.7, -9.1], ["VIENNA", "AT", 48.2, 16.4], ["MADRID", "ES", 40.4, -3.7],
      ["LONDON", "GB", 51.5, -0.1], ["FRANKFURT", "DE", 50.1, 8.7], ["COPENHAGEN", "DK", 55.7, 12.6], ["TALLINN", "EE", 59.4, 24.8],
    ];
    const COLS = [RGB.cyan, RGB.magenta, RGB.violet];
    const N = 1500, sphere = [];
    for (let i = 0; i < N; i++) {
      const phi = Math.acos(1 - (2 * (i + 0.5)) / N), th = Math.PI * (1 + Math.sqrt(5)) * (i + 0.5);
      sphere.push([Math.cos(th) * Math.sin(phi), Math.cos(phi), Math.sin(th) * Math.sin(phi)]);
    }
    const ll = (lat, lon) => { const a = (lat * Math.PI) / 180, o = (lon * Math.PI) / 180; return [Math.cos(a) * Math.sin(o), Math.sin(a), Math.cos(a) * Math.cos(o)]; };
    const YOU = ll(48.0, 2.0);
    let w, h, dpr, cx, cy, R, dim, time = 0, arcs = [], next = 0, ci = 0;
    const size = () => {
      dpr = Math.min(devicePixelRatio || 1, 2);
      w = canvas.clientWidth; h = canvas.clientHeight;
      canvas.width = w * dpr; canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const wide = w > 940;
      const vh = Math.min(h, innerHeight);
      R = wide ? Math.min(w * 0.22, vh * 0.34) : Math.min(w * 0.36, 190);
      cx = wide ? w * 0.75 : w * 0.5;
      cy = wide ? vh * 0.5 : h - R - Math.min(w * 0.12, 60);
      dim = 1;
    };
    const rotOf = (t) => ((-8 + 38 * Math.sin(t * 0.00009)) * Math.PI) / 180;
    const tilt = (20 * Math.PI) / 180;
    let cr, sr; const ct = Math.cos(tilt), st = Math.sin(tilt);
    const proj = (v) => {
      const x = v[0] * cr - v[2] * sr, z0 = v[0] * sr + v[2] * cr;
      const y = v[1] * ct - z0 * st, z = v[1] * st + z0 * ct;
      return [cx + R * x, cy - R * y, z];
    };
    const launch = (age = 0) => {
      const [city, cc, lat, lon] = CITIES[ci % CITIES.length];
      const e = ll(lat, lon), col = COLS[ci % 3];
      ci++;
      const d = Math.hypot(YOU[0] - e[0], YOU[1] - e[1], YOU[2] - e[2]);
      let m = [YOU[0] + e[0], YOU[1] + e[1], YOU[2] + e[2]];
      const ml = Math.hypot(...m) || 1, lift = 1.04 + 0.2 * d;
      m = m.map((v) => (v / ml) * lift);
      const pts = [];
      for (let k = 0; k <= 40; k++) {
        const u = k / 40;
        pts.push([0, 1, 2].map((j) => (1 - u) ** 2 * YOU[j] + 2 * u * (1 - u) * m[j] + u * u * e[j]));
      }
      arcs.push({ pts, col, label: `${city} ${cc}`, age });
    };
    const draw = (dt) => {
      time += dt;
      const rot = rotOf(time); cr = Math.cos(rot); sr = Math.sin(rot);
      ctx.clearRect(0, 0, w, h);
      ctx.globalCompositeOperation = "lighter";
      // atmosphere
      const g = ctx.createRadialGradient(cx, cy, R * 0.2, cx, cy, R * 1.5);
      g.addColorStop(0, rgba(RGB.violet, 0.1 * dim)); g.addColorStop(0.65, rgba(RGB.blue, 0.06 * dim)); g.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = g; ctx.fillRect(cx - R * 1.6, cy - R * 1.6, R * 3.2, R * 3.2);
      ctx.strokeStyle = rgba(RGB.cyan, 0.14 * dim); ctx.lineWidth = 1;
      ctx.beginPath(); ctx.arc(cx, cy, R * 1.003, 0, Math.PI * 2); ctx.stroke();
      // the dotted sphere
      const ds = Math.max(1.6, R / 150);
      for (const v of sphere) {
        const [x, y, z] = proj(v);
        if (z < -0.2) continue;
        const c = mix(RGB.blue, RGB.violet, (x - cx + R) / (2 * R));
        ctx.fillStyle = rgba(c, (0.2 + 0.8 * Math.max(0, z)) * dim);
        ctx.fillRect(x - ds / 2, y - ds / 2, ds, ds);
      }
      // arcs from you to each exit
      next -= dt;
      if (next <= 0) { launch(); next = 1100; }
      arcs = arcs.filter((a) => a.age < 5200);
      const [yx, yy] = proj(YOU);
      ctx.font = "700 11px 'JetBrains Mono', ui-monospace, monospace";
      for (const a of arcs) {
        a.age += dt;
        const grow = Math.min(1, 1 - (1 - a.age / 800) ** 3);
        const fade = a.age < 1800 ? 1 : Math.max(0, 1 - (a.age - 1800) / 3400);
        const n = Math.max(1, Math.round(40 * grow));
        const P = a.pts.slice(0, n + 1).map(proj);
        const [ex, ey] = [P[P.length - 1][0], P[P.length - 1][1]];
        const lg = ctx.createLinearGradient(yx, yy, ex, ey);
        lg.addColorStop(0, rgba(RGB.cyan, 0.9 * fade * dim)); lg.addColorStop(1, rgba(a.col, fade * dim));
        for (const [lw, al] of [[6, 0.12], [1.6, 1]]) {
          ctx.globalAlpha = al; ctx.strokeStyle = lg; ctx.lineWidth = lw;
          ctx.beginPath();
          P.forEach(([x, y], k) => (k ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
          ctx.stroke();
        }
        ctx.globalAlpha = 1;
        const z = P[P.length - 1][2];
        if (grow < 1) {
          ctx.fillStyle = rgba(RGB.ink, dim); ctx.fillRect(ex - 2, ey - 2, 4, 4);
        } else if (z > -0.25) {
          ctx.strokeStyle = rgba(a.col, fade * dim); ctx.lineWidth = 1.5;
          ctx.strokeRect(ex - 4.5, ey - 4.5, 9, 9);
          if (a.age < 3600) {
            ctx.fillStyle = rgba(RGB.ink, Math.min(1, (3600 - a.age) / 800) * dim);
            ctx.fillText(a.label, ex + 10, ey - 8);
          }
        }
      }
      // you
      ctx.globalCompositeOperation = "source-over";
      ctx.fillStyle = rgba(RGB.ink, dim); ctx.shadowColor = rgba(RGB.cyan, 1); ctx.shadowBlur = 16;
      ctx.beginPath(); ctx.arc(yx, yy, 4.5, 0, Math.PI * 2); ctx.fill(); ctx.shadowBlur = 0;
      ctx.textAlign = "right"; ctx.fillStyle = rgba(RGB.ink, 0.9 * dim);
      ctx.fillText("YOU", yx - 11, yy + 4); ctx.textAlign = "left";
    };
    size();
    // Start mid-show: a few arcs already out, so a still frame looks alive.
    for (let k = 4; k >= 0; k--) launch(k * 1100 + 300);
    draw(0);
    document.fonts?.ready.then(() => draw(0));
    addEventListener("resize", () => { size(); draw(0); });
    if (!still) whileVisible(canvas, draw);
  }

  // ---------------------------------------------------------------- hex rain behind a band
  $$("[data-rain]").forEach((band) => {
    const c = document.createElement("canvas");
    c.className = "rain"; c.setAttribute("aria-hidden", "true");
    band.prepend(c);
    const ctx = c.getContext("2d"), col = RGB[band.dataset.rain] || RGB.cyan;
    let w, h, cols = [];
    const STEP = 18, GAP = 26;
    const size = () => {
      const dpr = Math.min(devicePixelRatio || 1, 2);
      w = c.clientWidth; h = c.clientHeight;
      c.width = w * dpr; c.height = h * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      cols = [];
      for (let x = 8; x < w; x += GAP) if (Math.random() < 0.55) cols.push({ x, y: Math.random() * h, v: 0.02 + Math.random() * 0.05, len: 6 + Math.floor(Math.random() * 16), chars: [] });
    };
    const draw = (dt) => {
      ctx.clearRect(0, 0, w, h);
      ctx.font = "500 13px 'JetBrains Mono', ui-monospace, monospace";
      for (const k of cols) {
        k.y += k.v * dt;
        if (k.y - k.len * STEP > h) k.y = -Math.random() * 200;
        if (!k.chars.length || Math.random() < 0.08) k.chars = Array.from({ length: k.len }, () => pick("0123456789ABCDEF"));
        for (let j = 0; j < k.len; j++) {
          const y = k.y - j * STEP;
          if (y < -STEP || y > h + STEP) continue;
          const a = (1 - j / k.len) ** 1.6;
          ctx.fillStyle = j === 0 ? rgba(mix(col, RGB.ink, 0.6), 0.9) : rgba(col, 0.55 * a);
          ctx.fillText(k.chars[j], k.x, y);
        }
      }
    };
    size(); draw(0);
    addEventListener("resize", () => { size(); draw(0); });
    if (!still) whileVisible(c, draw);
  });

  // ---------------------------------------------------------------- requests fanning out
  const flow = $("[data-flow]");
  if (flow) {
    const reqs = $$(".req", flow);
    new IntersectionObserver(async ([e], o) => {
      if (!e.isIntersecting) return;
      o.disconnect();
      for (const r of reqs) { r.classList.add("on"); await sleep(380); }
    }, { threshold: 0.3 }).observe(flow);
  }

  // ---------------------------------------------------------------- the monitor demo
  const mon = $("[data-monitor]");
  if (mon) {
    const ART = [
      "      ▄▄████▄▄      ",
      "    ▄██▀    ▀██▄    ",
      "   ██▀  ▄▄▄▄  ▀██   ",
      "  ██   █▀  ▀█   ██  ",
      "  ██   ▀▄▄▄▄▀   ██  ",
      "  ▀██▄        ▄██▀  ",
      "    ▀▀██▄▄▄▄██▀▀    ",
      "     c l o a k      ",
    ];
    const art = $("[data-art]", mon);
    ART.forEach((l, i) => {
      const t = i / (ART.length - 1);
      const d = document.createElement("div");
      d.textContent = l;
      d.style.color = `rgb(${mix(RGB.blue, RGB.violet, t).join(",")})`;
      art.append(d);
    });
    const rowsEl = $("[data-rows]", mon), filterEl = $("[data-filter]", mon), counters = $("[data-counters]", mon);
    const pad = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s.padEnd(n));
    const events = [
      ["vpn", "firefox", "duckduckgo.com:443", "swiss via ch-zrh-wg-104 [CH] (rule 1)"],
      ["vpn", "git", "github.com:443", "vpn via is-rey-wg-002 [IS]"],
      ["BLOCKED", "(lookup)", "googleads.g.doubleclick.net", "ads"],
      ["vpn", "firefox", "en.wikipedia.org:443", "swiss via ch-zrh-wg-211 [CH] (rule 1)"],
      ["vpn", "cargo", "index.crates.io:443", "vpn via se-sto-wg-008 [SE]"],
      ["direct", "firefox", "mybank.example:443", "bank"],
      ["BLOCKED", "(lookup)", "telemetry.example-app.io", "ads"],
      ["vpn", "ssh", "github.com:22", "vpn via nl-ams-wg-019 [NL]"],
      ["vpn", "spotify", "spclient.wg.spotify.com:443", "vpn via fi-hel-wg-003 [FI]"],
      ["BLOCKED", "(lookup)", "app-measurement.com", "ads"],
      ["vpn", "curl", "api.github.com:443", "vpn via sg-sin-wg-001 [SG]"],
      ["direct", "steam", "store.steampowered.com:443", "games"],
      ["vpn", "thunderbird", "imap.mailbox.example:993", "vpn via de-fra-wg-305 [DE]"],
      ["BLOCKED", "(lookup)", "connect.facebook.net", "ads"],
      ["vpn", "firefox", "news.ycombinator.com:443", "swiss via ch-zrh-wg-087 [CH] (rule 1)"],
      ["vpn", "pip", "pypi.org:443", "vpn via ro-buh-wg-012 [RO]"],
      ["BLOCKED", "kiosk-app", "example.org:443", "no kiosk"],
      ["vpn", "code", "marketplace.visualstudio.com:443", "vpn via ca-tor-wg-020 [CA]"],
      ["vpn", "git", "codeload.github.com:443", "vpn via jp-tyo-wg-201 [JP]"],
      ["BLOCKED", "(lookup)", "ssl.google-analytics.com", "ads"],
    ];
    let filter = "", list = [], n = 0, seq = 0;
    const clock = () => new Date().toTimeString().slice(0, 8);
    const matches = (line) => {
      if (!filter) return true;
      const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
      const want = words.filter((w) => !w.startsWith("!")), not = words.filter((w) => w.startsWith("!")).map((w) => w.slice(1));
      const l = line.toLowerCase();
      return (!want.length || want.some((w) => l.includes(w))) && !not.some((w) => w && l.includes(w));
    };
    const render = () => {
      // Rows are made once; only a new one slides in, so the rest stay still.
      rowsEl.replaceChildren(...list.filter((r) => matches(r.text)).slice(-10).map((r) => {
        if (!r.el) {
          r.el = document.createElement("div");
          r.el.className = `row ${r.kind} new`;
          r.el.textContent = r.text;
          r.el.addEventListener("animationend", () => r.el.classList.remove("new"), { once: true });
        }
        return r.el;
      }));
    };
    const tick = () => {
      const [what, prog, dest, route] = events[seq++ % events.length];
      const kind = what === "BLOCKED" ? "blocked" : what;
      const text = `${clock()}  ${pad(what, 7)}  ${pad(prog, 16)}  ${pad(dest, 44)}  ${route}`;
      list.push({ kind, text });
      if (list.length > 200) list.shift();
      n++;
      counters.textContent = `connections: ${8121 + n} through the VPN, 214 direct, 37 blocked, ${2930 + Math.floor(n / 3)} lookups blocked`;
      render();
    };
    const typeFilter = async (text) => {
      for (const ch of text) { filter += ch; filterEl.textContent = filter; render(); await sleep(110); }
    };
    const clearFilter = async () => {
      while (filter) { filter = filter.slice(0, -1); filterEl.textContent = filter; render(); await sleep(45); }
    };
    let started = false;
    const start = async () => {
      if (started) return;
      started = true;
      for (let i = 0; i < 9; i++) tick();
      if (still) return;
      setInterval(tick, 900);
      while (true) {
        await sleep(6500); await typeFilter("github"); await sleep(5000); await clearFilter();
        await sleep(5000); await typeFilter("BLOCKED"); await sleep(5000); await clearFilter();
        await sleep(5000); await typeFilter("vpn !firefox"); await sleep(5000); await clearFilter();
      }
    };
    if (calm) start();
    else new IntersectionObserver(([e]) => { if (e.isIntersecting) start(); }, { threshold: 0.25 }).observe(mon);
  }

  // ---------------------------------------------------------------- blocklist switches
  const lists = $("[data-lists]");
  if (lists) {
    const tally = $("[data-tally]"), cmd = $("[data-cmd]");
    const update = (changed) => {
      const total = $$(".list.on", lists).reduce((s, l) => s + Number(l.dataset.n), 0);
      tally.textContent = `≈${Math.round(total / 1000).toLocaleString("en")},000`;
      if (changed) {
        const name = $("b", changed).textContent.split(" ")[0];
        cmd.textContent = changed.classList.contains("on") ? `cloak block add ${name}` : `cloak block remove ${name}`;
      }
    };
    const toggle = (l) => {
      l.classList.toggle("on");
      $(".switch", l).setAttribute("aria-checked", l.classList.contains("on"));
      update(l);
    };
    $$(".list", lists).forEach((l) => {
      const sw = $(".switch", l);
      sw.tabIndex = 0;
      sw.setAttribute("aria-label", $("b", l).textContent);
      l.addEventListener("click", () => toggle(l));
      sw.addEventListener("keydown", (e) => { if (e.key === " " || e.key === "Enter") { e.preventDefault(); toggle(l); } });
    });
    update();
  }

  // ---------------------------------------------------------------- install tabs
  const tabs = $("[data-tabs]");
  if (tabs) {
    $$("[role=tab]", tabs).forEach((b) => b.addEventListener("click", () => {
      $$("[role=tab]", tabs).forEach((x) => x.setAttribute("aria-selected", x === b));
      $$("[data-panel]", tabs).forEach((p) => (p.hidden = p.dataset.panel !== b.dataset.tab));
    }));
  }

  // ---------------------------------------------------------------- downloads
  const grid = $(".downloads");
  if (grid) {
    // The visitor's system first, highlighted.
    const ua = navigator.userAgent;
    const os = /Windows/.test(ua) ? "windows" : /Mac OS X|Macintosh/.test(ua) ? "mac" : /Linux|X11/.test(ua) ? "linux" : "";
    const mine = $$(".dl", grid).filter((d) => d.dataset.os === os);
    if (mine.length) {
      mine[0].classList.add("mine");
      mine.slice().reverse().forEach((d) => grid.insertBefore(d, grid.firstChild));
    }
    $$("[data-channel]").forEach((b) => b.addEventListener("click", () => {
      const ch = b.dataset.channel;
      $$("[data-channel]").forEach((x) => x.setAttribute("aria-checked", x === b));
      const base = grid.dataset[ch === "nightly" ? "baseNightly" : "baseStable"];
      $$(".dl", grid).forEach((d) => (d.href = base + d.dataset.file));
      $$("[data-note]").forEach((p) => (p.hidden = p.dataset.note !== ch));
    }));
  }
})();
