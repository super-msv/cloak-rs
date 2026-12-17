// cloak site: motion and the little demos. No dependencies, no requests.
(() => {
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const sleep = (ms) => new Promise((r) => setTimeout(r, still ? 0 : ms));
  const pick = (a) => a[Math.floor(Math.random() * a.length)];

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
  $$("[data-reveal-words]").forEach((h) => {
    let i = 0;
    const split = (node) => {
      [...node.childNodes].forEach((n) => {
        if (n.nodeType === 3) {
          const frag = document.createDocumentFragment();
          n.textContent.split(/(\s+)/).forEach((part) => {
            if (!part) return;
            if (/^\s+$/.test(part)) return frag.append(part);
            const w = document.createElement("span");
            w.className = "w";
            const inner = document.createElement("span");
            inner.textContent = part;
            w.style.setProperty("--i", i++);
            w.append(inner);
            frag.append(w);
          });
          n.replaceWith(frag);
        } else if (n.nodeType === 1) split(n);
      });
    };
    split(h);
  });
  const io = new IntersectionObserver(
    (entries) => entries.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }),
    { threshold: 0.15, rootMargin: "0px 0px -6% 0px" },
  );
  $$("[data-reveal], [data-reveal-words]").forEach((el) => io.observe(el));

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

  // ---------------------------------------------------------------- the exits field
  const canvas = $("#exits");
  if (canvas) {
    const ctx = canvas.getContext("2d");
    const codes = ["CH", "IS", "SE", "NL", "FI", "SG", "DE", "CA", "JP", "RO", "NO", "PT", "AT", "NZ", "ES", "BR", "GB", "US", "DK", "EE"];
    let w, h, dpr, nodes = [], stars = [], pulses = [], origin;
    const size = () => {
      dpr = Math.min(devicePixelRatio || 1, 2);
      w = canvas.clientWidth; h = canvas.clientHeight;
      canvas.width = w * dpr; canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      origin = { x: w * (w > 900 ? 0.78 : 0.5), y: h * (w > 900 ? 0.52 : 0.72) };
      const R = Math.min(w, h) * (w > 900 ? 0.42 : 0.46);
      nodes = Array.from({ length: 64 }, (_, i) => {
        const a = (i / 64) * Math.PI * 2 + Math.random() * 0.12;
        const r = R * (0.55 + Math.random() * 0.45);
        return { x: origin.x + Math.cos(a) * r * 1.25, y: origin.y + Math.sin(a) * r * 0.78, code: pick(codes), heat: 0 };
      });
      stars = Array.from({ length: Math.round((w * h) / 9000) }, () => ({ x: Math.random() * w, y: Math.random() * h, r: Math.random() * 1.1 + 0.2, t: Math.random() * 6 }));
    };
    size();
    addEventListener("resize", size);
    const launch = () => {
      const n = pick(nodes);
      const bend = (Math.random() - 0.5) * 160;
      pulses.push({ n, t: 0, bend, speed: 0.012 + Math.random() * 0.01 });
    };
    let visible = true;
    new IntersectionObserver(([e]) => (visible = e.isIntersecting)).observe(canvas);
    let last = 0, acc = 0;
    const frame = (now) => {
      requestAnimationFrame(frame);
      if (!visible || document.hidden) return;
      const dt = Math.min(64, now - last); last = now;
      acc += dt;
      if (acc > 260) { acc = 0; launch(); }
      ctx.clearRect(0, 0, w, h);
      // stars
      for (const s of stars) {
        s.t += dt / 1000;
        ctx.globalAlpha = 0.25 + 0.25 * Math.sin(s.t * 1.3);
        ctx.fillStyle = "#b5a8ff";
        ctx.fillRect(s.x, s.y, s.r, s.r);
      }
      ctx.globalAlpha = 1;
      // the orbit glow
      const g = ctx.createRadialGradient(origin.x, origin.y, 0, origin.x, origin.y, Math.min(w, h) * 0.55);
      g.addColorStop(0, "rgba(139,92,246,0.20)");
      g.addColorStop(0.4, "rgba(79,124,255,0.07)");
      g.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = g; ctx.fillRect(0, 0, w, h);
      // pulses: you → an exit, along a curve
      pulses = pulses.filter((p) => p.t < 1.25);
      for (const p of pulses) {
        p.t += p.speed * (dt / 16);
        const cx = (origin.x + p.n.x) / 2 + p.bend, cy = (origin.y + p.n.y) / 2 - Math.abs(p.bend) * 0.4;
        const tt = Math.min(1, p.t);
        const fade = p.t > 1 ? 1 - (p.t - 1) * 4 : 1;
        const grad = ctx.createLinearGradient(origin.x, origin.y, p.n.x, p.n.y);
        grad.addColorStop(0, `rgba(79,124,255,${0.05 * fade})`);
        grad.addColorStop(1, `rgba(192,132,252,${0.55 * fade})`);
        ctx.strokeStyle = grad; ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(origin.x, origin.y);
        // draw the curve up to tt
        const steps = 24;
        for (let i = 1; i <= steps * tt; i++) {
          const u = i / steps;
          const x = (1 - u) ** 2 * origin.x + 2 * (1 - u) * u * cx + u * u * p.n.x;
          const y = (1 - u) ** 2 * origin.y + 2 * (1 - u) * u * cy + u * u * p.n.y;
          ctx.lineTo(x, y);
        }
        ctx.stroke();
        if (p.t >= 1 && !p.done) { p.done = true; p.n.heat = 1; }
        if (p.t < 1) {
          const u = tt;
          const x = (1 - u) ** 2 * origin.x + 2 * (1 - u) * u * cx + u * u * p.n.x;
          const y = (1 - u) ** 2 * origin.y + 2 * (1 - u) * u * cy + u * u * p.n.y;
          ctx.fillStyle = "#fff"; ctx.shadowColor = "#a855f7"; ctx.shadowBlur = 12;
          ctx.beginPath(); ctx.arc(x, y, 1.8, 0, Math.PI * 2); ctx.fill(); ctx.shadowBlur = 0;
        }
      }
      // exits
      ctx.font = "600 10px 'JetBrains Mono', monospace";
      for (const n of nodes) {
        n.heat = Math.max(0, n.heat - dt / 1400);
        const a = 0.25 + n.heat * 0.75;
        ctx.fillStyle = `rgba(${Math.round(120 + 72 * n.heat)},${Math.round(130 - 20 * n.heat)},255,${a})`;
        ctx.beginPath(); ctx.arc(n.x, n.y, 1.6 + n.heat * 2.4, 0, Math.PI * 2); ctx.fill();
        if (n.heat > 0.05) {
          ctx.fillStyle = `rgba(233,230,255,${n.heat})`;
          ctx.fillText(n.code, n.x + 7, n.y + 3);
        }
      }
      // you
      ctx.fillStyle = "#fff"; ctx.shadowColor = "#4f7cff"; ctx.shadowBlur = 24;
      ctx.beginPath(); ctx.arc(origin.x, origin.y, 4, 0, Math.PI * 2); ctx.fill(); ctx.shadowBlur = 0;
      ctx.fillStyle = "rgba(233,230,255,0.75)";
      ctx.fillText("you", origin.x + 9, origin.y + 4);
    };
    if (!still) requestAnimationFrame(frame);
    else { size(); for (let i = 0; i < 12; i++) launch(); }
  }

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
      const mix = (a, b) => Math.round(a + (b - a) * t);
      const d = document.createElement("div");
      d.textContent = l;
      d.style.color = `rgb(${mix(79, 168)},${mix(124, 85)},${mix(255, 247)})`;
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
    const clock = () => { const d = new Date(); return d.toTimeString().slice(0, 8); };
    const matches = (line) => {
      if (!filter) return true;
      const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
      const want = words.filter((w) => !w.startsWith("!")), not = words.filter((w) => w.startsWith("!")).map((w) => w.slice(1));
      const l = line.toLowerCase();
      return (!want.length || want.some((w) => l.includes(w))) && !not.some((w) => w && l.includes(w));
    };
    const render = () => {
      rowsEl.replaceChildren(...list.filter((r) => matches(r.text)).slice(-14).map((r) => {
        const d = document.createElement("div");
        d.className = `row ${r.kind}`;
        d.textContent = r.text;
        return d;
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
    new IntersectionObserver(async ([e]) => {
      if (!e.isIntersecting || started) return;
      started = true;
      for (let i = 0; i < 9; i++) tick();
      if (still) return;
      setInterval(tick, 900);
      while (true) {
        await sleep(6500); await typeFilter("github"); await sleep(5000); await clearFilter();
        await sleep(5000); await typeFilter("BLOCKED"); await sleep(5000); await clearFilter();
        await sleep(5000); await typeFilter("vpn !firefox"); await sleep(5000); await clearFilter();
      }
    }, { threshold: 0.25 }).observe(mon);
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
    $$(".list", lists).forEach((l) => l.addEventListener("click", () => {
      l.classList.toggle("on");
      $(".switch", l).setAttribute("aria-checked", l.classList.contains("on"));
      update(l);
    }));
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
})();
