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
  const RGB = { cyan: [0, 236, 255], blue: [79, 124, 255], violet: [168, 85, 247], magenta: [255, 46, 214], rose: [251, 80, 120], acid: [250, 214, 40], ink: [232, 230, 255] };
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

  // ---------------------------------------------------------------- page scenes
  // Every page's hero picture is a canvas scene: a function of time `t` (ms)
  // that draws one frame. This is the plumbing they share: sharp on any
  // screen, redrawn on resize, run only while on screen and the tab is
  // visible, at most 30 frames a second. With reduced motion (or ?still for
  // screenshots) it draws one frame, at `settle`, where the story reads.
  const kit = {
    RGB, rgba, mix, pick,
    clamp: (v, a, b) => Math.max(a, Math.min(b, v)),
    ease: (u) => 1 - (1 - Math.max(0, Math.min(1, u))) ** 3,
    // Where a scene should draw: the right half of a wide hero, or the
    // band under the text on a narrow one (see .page-hero in style.css).
    stage(w, h) {
      if (w > 940) return { x: w * 0.5, y: 84, w: w * 0.48, h: h - 124, wide: true };
      const sh = Math.min(w * 0.84, 368);
      return { x: 0, y: h - sh - 8, w, h: sh, wide: false };
    },
    dot(ctx, x, y, s, c, a) { ctx.fillStyle = rgba(c, a); ctx.fillRect(x - s / 2, y - s / 2, s, s); },
    line(ctx, x1, y1, x2, y2, c, a, gap = 6, s = 1.6) {
      const n = Math.max(1, Math.round(Math.hypot(x2 - x1, y2 - y1) / gap));
      ctx.fillStyle = rgba(c, a);
      for (let i = 0; i <= n; i++) ctx.fillRect(x1 + ((x2 - x1) * i) / n - s / 2, y1 + ((y2 - y1) * i) / n - s / 2, s, s);
    },
    rect(ctx, x, y, w, h, c, a, gap = 7, s = 1.6) {
      kit.line(ctx, x, y, x + w, y, c, a, gap, s); kit.line(ctx, x + w, y, x + w, y + h, c, a, gap, s);
      kit.line(ctx, x + w, y + h, x, y + h, c, a, gap, s); kit.line(ctx, x, y + h, x, y, c, a, gap, s);
    },
    ring(ctx, cx, cy, r, c, a, gap = 7, s = 1.6, from = 0, to = Math.PI * 2) {
      const n = Math.max(6, Math.round((r * (to - from)) / gap));
      ctx.fillStyle = rgba(c, a);
      for (let i = 0; i <= n; i++) { const k = from + ((to - from) * i) / n; ctx.fillRect(cx + r * Math.cos(k) - s / 2, cy + r * Math.sin(k) - s / 2, s, s); }
    },
    glow(ctx, x, y, r, c, a = 1) {
      ctx.save(); ctx.shadowColor = rgba(c, a); ctx.shadowBlur = r * 4;
      ctx.fillStyle = rgba(mix(c, RGB.ink, 0.55), a); ctx.fillRect(x - r, y - r, r * 2, r * 2); ctx.restore();
    },
    text(ctx, s, x, y, c, a = 1, align = "left", size = 11, weight = 700) {
      ctx.font = `${weight} ${size}px 'JetBrains Mono', ui-monospace, monospace`;
      ctx.textAlign = align; ctx.fillStyle = rgba(c, a); ctx.fillText(s, x, y); ctx.textAlign = "left";
    },
    // A point along a quadratic curve from a to b, bowed by `bend`.
    curve(a, b, bend, u) {
      const mx = (a[0] + b[0]) / 2 - (b[1] - a[1]) * bend, my = (a[1] + b[1]) / 2 + (b[0] - a[0]) * bend;
      return [(1 - u) ** 2 * a[0] + 2 * u * (1 - u) * mx + u * u * b[0], (1 - u) ** 2 * a[1] + 2 * u * (1 - u) * my + u * u * b[1]];
    },
    curveDots(ctx, a, b, bend, c, al, n = 40, s = 1.6, upto = 1) {
      ctx.fillStyle = rgba(c, al);
      for (let i = 0; i <= n * upto; i++) { const [x, y] = kit.curve(a, b, bend, i / n); ctx.fillRect(x - s / 2, y - s / 2, s, s); }
    },
  };
  window.cloakScene = (canvas, { draw, settle = 0 }) => {
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    let w = 0, h = 0, t = settle, on = false, last = 0;
    const frame = () => {
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      const dpr = canvas.width / Math.max(1, w);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      draw(ctx, kit, t, w, h, kit.stage(w, h));
    };
    const size = () => {
      const dpr = Math.min(devicePixelRatio || 1, 2);
      w = canvas.clientWidth; h = canvas.clientHeight;
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      frame();
    };
    new ResizeObserver(size).observe(canvas);
    document.fonts?.ready.then(frame);
    if (calm) return;
    const loop = (now) => {
      if (!on || document.hidden) { last = 0; return; }
      if (!last || now - last >= 32) { t += last ? Math.min(64, now - last) : 16; last = now; frame(); }
      requestAnimationFrame(loop);
    };
    const wake = () => { if (on && !document.hidden && !last) requestAnimationFrame(loop); };
    new IntersectionObserver(([e]) => { on = e.isIntersecting; wake(); }).observe(canvas);
    document.addEventListener("visibilitychange", wake);
  };

  // ---------------------------------------------------------------- header, menu, progress
  const header = $(".site-header");
  const progress = $(".progress");
  const onScroll = () => {
    header?.classList.toggle("scrolled", scrollY > 12);
    const max = document.documentElement.scrollHeight - innerHeight;
    progress?.style.setProperty("--p", max > 0 ? scrollY / max : 0);
  };
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();
  const menu = $(".menu-btn");
  if (menu && header) {
    const set = (open) => { header.classList.toggle("open", open); menu.setAttribute("aria-expanded", open); menu.textContent = open ? "Close" : "Menu"; };
    menu.addEventListener("click", () => set(!header.classList.contains("open")));
    addEventListener("keydown", (e) => { if (e.key === "Escape" && header.classList.contains("open")) { set(false); menu.focus(); } });
    $$(".nav a").forEach((a) => a.addEventListener("click", () => set(false)));
  }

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
      sw.setAttribute("role", "switch");
      sw.setAttribute("aria-checked", l.classList.contains("on"));
      sw.tabIndex = 0;
      sw.setAttribute("aria-label", $("b", l).textContent);
      l.addEventListener("click", () => toggle(l));
      sw.addEventListener("keydown", (e) => { if (e.key === " " || e.key === "Enter") { e.preventDefault(); toggle(l); } });
    });
    update();
  }

  // ---------------------------------------------------------------- install tabs
  // ---------------------------------------------------------------- downloads: the command line tools, then the desktop app
  const grids = $$(".downloads");
  if (grids.length) {
    // The visitor's system first, highlighted.
    const ua = navigator.userAgent;
    const os = /Windows/.test(ua) ? "windows" : /Mac OS X|Macintosh/.test(ua) ? "mac" : /Linux|X11/.test(ua) ? "linux" : "";
    for (const grid of grids) {
      const mine = $$(".dl", grid).filter((d) => d.dataset.os === os);
      if (mine.length) {
        mine[0].classList.add("mine");
        mine.slice().reverse().forEach((d) => grid.insertBefore(d, grid.firstChild));
      }
    }
    const bases = grids[0].dataset;
    const radios = $$("[data-channel]");
    const choose = (b) => {
      const ch = b.dataset.channel;
      radios.forEach((x) => { x.setAttribute("aria-checked", x === b); x.tabIndex = x === b ? 0 : -1; });
      const base = bases[ch === "nightly" ? "baseNightly" : "baseStable"];
      $$(".downloads .dl").forEach((d) => (d.href = base + d.dataset.file));
      $$("[data-note]").forEach((p) => (p.hidden = p.dataset.note !== ch));
    };
    radios.forEach((b, i) => {
      b.tabIndex = b.getAttribute("aria-checked") === "true" ? 0 : -1;
      b.addEventListener("click", () => choose(b));
      // a radio group moves with the arrow keys, and is one stop for tab
      b.addEventListener("keydown", (e) => {
        const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
        if (!step) return;
        e.preventDefault();
        const next = radios[(i + step + radios.length) % radios.length];
        choose(next);
        next.focus();
      });
    });
  }
  // ---------------------------------------------------------------- keyboard and idle tabs
  // A code block too wide for the screen scrolls; make it a tab stop so the
  // keyboard can scroll it too.
  const scrollable = () => $$("pre").forEach((p) => {
    if (p.scrollWidth > p.clientWidth + 1) { p.tabIndex = 0; if (!p.hasAttribute("aria-label")) p.setAttribute("aria-label", "Code, scrolls sideways"); }
    else if (p.tabIndex === 0) p.removeAttribute("tabindex");
  });
  scrollable();
  addEventListener("resize", scrollable);
  // The grain stops while the tab is hidden.
  const idle = () => document.documentElement.classList.toggle("hidden-tab", document.hidden);
  document.addEventListener("visibilitychange", idle);
})();
