// Home: the globe. Every site leaves from a different city.
(() => {
  const CITIES = [
    ["ZURICH", "CH", 47.4, 8.5], ["SINGAPORE", "SG", 1.35, 103.8], ["REYKJAVIK", "IS", 64.1, -21.9], ["TORONTO", "CA", 43.7, -79.4],
    ["STOCKHOLM", "SE", 59.3, 18.1], ["TOKYO", "JP", 35.7, 139.7], ["AMSTERDAM", "NL", 52.4, 4.9], ["SAO PAULO", "BR", -23.5, -46.6],
    ["HELSINKI", "FI", 60.2, 24.9], ["NEW YORK", "US", 40.7, -74.0], ["BUCHAREST", "RO", 44.4, 26.1], ["JOHANNESBURG", "ZA", -26.2, 28.0],
    ["OSLO", "NO", 59.9, 10.8], ["LISBON", "PT", 38.7, -9.1], ["VIENNA", "AT", 48.2, 16.4], ["MADRID", "ES", 40.4, -3.7],
    ["LONDON", "GB", 51.5, -0.1], ["FRANKFURT", "DE", 50.1, 8.7], ["COPENHAGEN", "DK", 55.7, 12.6], ["TALLINN", "EE", 59.4, 24.8],
  ];
  const N = 1500, sphere = [];
  for (let i = 0; i < N; i++) {
    const phi = Math.acos(1 - (2 * (i + 0.5)) / N), th = Math.PI * (1 + Math.sqrt(5)) * (i + 0.5);
    sphere.push([Math.cos(th) * Math.sin(phi), Math.cos(phi), Math.sin(th) * Math.sin(phi)]);
  }
  const ll = (lat, lon) => { const a = (lat * Math.PI) / 180, o = (lon * Math.PI) / 180; return [Math.cos(a) * Math.sin(o), Math.sin(a), Math.cos(a) * Math.cos(o)]; };
  const YOU = ll(48.0, 2.0);
  // Each arc's points, from you to its city, made once.
  const ARCS = CITIES.map(([city, cc, lat, lon]) => {
    const e = ll(lat, lon);
    const d = Math.hypot(YOU[0] - e[0], YOU[1] - e[1], YOU[2] - e[2]);
    let m = [YOU[0] + e[0], YOU[1] + e[1], YOU[2] + e[2]];
    const ml = Math.hypot(...m) || 1, lift = 1.04 + 0.2 * d;
    m = m.map((v) => (v / ml) * lift);
    const pts = [];
    for (let k = 0; k <= 40; k++) {
      const u = k / 40;
      pts.push([0, 1, 2].map((j) => (1 - u) ** 2 * YOU[j] + 2 * u * (1 - u) * m[j] + u * u * e[j]));
    }
    return { pts, label: `${city} ${cc}` };
  });
  const EVERY = 1100, LIFE = 5200;
  const tilt = (20 * Math.PI) / 180, ct = Math.cos(tilt), st = Math.sin(tilt);

  cloakScene(document.getElementById("exits"), {
    settle: 5 * EVERY + 300,
    draw(ctx, k, t, w, h) {
      const { RGB, rgba, mix } = k;
      const COLS = [RGB.cyan, RGB.magenta, RGB.violet];
      const wide = w > 940, vh = Math.min(h, innerHeight);
      const R = wide ? Math.min(w * 0.22, vh * 0.34) : Math.min(w * 0.36, 190);
      const cx = wide ? w * 0.75 : w * 0.5;
      const cy = wide ? vh * 0.5 : h - R - Math.min(w * 0.12, 60);
      const rot = ((-8 + 38 * Math.sin(t * 0.00009)) * Math.PI) / 180, cr = Math.cos(rot), sr = Math.sin(rot);
      const proj = (v) => {
        const x = v[0] * cr - v[2] * sr, z0 = v[0] * sr + v[2] * cr;
        const y = v[1] * ct - z0 * st, z = v[1] * st + z0 * ct;
        return [cx + R * x, cy - R * y, z];
      };
      ctx.globalCompositeOperation = "lighter";
      const g = ctx.createRadialGradient(cx, cy, R * 0.2, cx, cy, R * 1.5);
      g.addColorStop(0, rgba(RGB.violet, 0.1)); g.addColorStop(0.65, rgba(RGB.blue, 0.06)); g.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = g; ctx.fillRect(cx - R * 1.6, cy - R * 1.6, R * 3.2, R * 3.2);
      ctx.strokeStyle = rgba(RGB.cyan, 0.14); ctx.lineWidth = 1;
      ctx.beginPath(); ctx.arc(cx, cy, R * 1.003, 0, Math.PI * 2); ctx.stroke();
      const ds = Math.max(1.6, R / 150);
      for (const v of sphere) {
        const [x, y, z] = proj(v);
        if (z < -0.2) continue;
        ctx.fillStyle = rgba(mix(RGB.blue, RGB.violet, (x - cx + R) / (2 * R)), 0.2 + 0.8 * Math.max(0, z));
        ctx.fillRect(x - ds / 2, y - ds / 2, ds, ds);
      }
      // The arcs out: one leaves every EVERY ms, each to the next city.
      const [yx, yy] = proj(YOU);
      ctx.font = "700 11px 'JetBrains Mono', ui-monospace, monospace";
      const newest = Math.floor(t / EVERY);
      for (let n = newest - Math.ceil(LIFE / EVERY); n <= newest; n++) {
        if (n < 0) continue;
        const age = t - n * EVERY, a = ARCS[n % ARCS.length], col = COLS[n % 3];
        if (age >= LIFE) continue;
        const grow = Math.min(1, 1 - (1 - age / 800) ** 3);
        const fade = age < 1800 ? 1 : Math.max(0, 1 - (age - 1800) / 3400);
        const P = a.pts.slice(0, Math.max(1, Math.round(40 * grow)) + 1).map(proj);
        const [ex, ey, ez] = P[P.length - 1];
        const lg = ctx.createLinearGradient(yx, yy, ex, ey);
        lg.addColorStop(0, rgba(RGB.cyan, 0.9 * fade)); lg.addColorStop(1, rgba(col, fade));
        for (const [lw, al] of [[6, 0.12], [1.6, 1]]) {
          ctx.globalAlpha = al; ctx.strokeStyle = lg; ctx.lineWidth = lw;
          ctx.beginPath();
          P.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
          ctx.stroke();
        }
        ctx.globalAlpha = 1;
        if (grow < 1) {
          ctx.fillStyle = rgba(RGB.ink, 1); ctx.fillRect(ex - 2, ey - 2, 4, 4);
        } else if (ez > -0.25) {
          ctx.strokeStyle = rgba(col, fade); ctx.lineWidth = 1.5;
          ctx.strokeRect(ex - 4.5, ey - 4.5, 9, 9);
          if (age < 3600) { ctx.fillStyle = rgba(RGB.ink, Math.min(1, (3600 - age) / 800)); ctx.fillText(a.label, ex + 10, ey - 8); }
        }
      }
      ctx.globalCompositeOperation = "source-over";
      ctx.fillStyle = rgba(RGB.ink, 1); ctx.shadowColor = rgba(RGB.cyan, 1); ctx.shadowBlur = 16;
      ctx.beginPath(); ctx.arc(yx, yy, 4.5, 0, Math.PI * 2); ctx.fill(); ctx.shadowBlur = 0;
      ctx.textAlign = "right"; ctx.fillStyle = rgba(RGB.ink, 0.9);
      ctx.fillText("YOU", yx - 11, yy + 4); ctx.textAlign = "left";
    },
  });
})();
