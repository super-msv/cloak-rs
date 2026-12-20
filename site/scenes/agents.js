// Agent tools: an agent's requests meet cloak's wall. Allowed ones pass the
// gate and leave for the web, each written to the encrypted audit log;
// one that isn't allowed bounces.
(() => {
  const REQS = [["fetch docs.rs", 1], ["search \"wireguard\"", 1], ["fetch 192.168.1.1", 0], ["fetch example.org", 1]];
  const EACH = 1600;
  const hex = (n) => ((Math.imul(n + 1, 2654435761) >>> 0).toString(16) + "00000000").slice(0, 8);
  cloakScene(document.querySelector(".page-hero canvas"), {
    settle: 4 * EACH + 1200,
    draw(ctx, k, t, w, h, st) {
      const { RGB } = k;
      const P = (fx, fy) => [st.x + fx * st.w, st.y + fy * st.h];
      const agent = P(0.1, 0.4), wallX = st.x + st.w * 0.5, gate = [wallX, st.y + st.h * 0.4];
      // the agent
      k.rect(ctx, agent[0] - 26, agent[1] - 26, 52, 52, RGB.magenta, 0.7, 5, 1.8);
      k.text(ctx, "AGENT", agent[0], agent[1] + 4, RGB.magenta, 0.95, "center", 10);
      // the wall, with one gate
      k.line(ctx, wallX, st.y + st.h * 0.04, wallX, gate[1] - 18, RGB.violet, 0.7, 5, 2);
      k.line(ctx, wallX, gate[1] + 18, wallX, st.y + st.h * 0.66, RGB.violet, 0.7, 5, 2);
      k.text(ctx, "cloak", wallX, st.y + st.h * 0.04 - 8, RGB.violet, 0.9, "center", 10);
      // the web: a cluster of dots
      const web = P(0.86, 0.4);
      for (let i = 0; i < 26; i++) {
        const a = i * 2.399, r = 4 + 3.4 * Math.sqrt(i) * 2.2;
        k.dot(ctx, web[0] + r * Math.cos(a), web[1] + r * Math.sin(a) * 0.9, 2, RGB.cyan, 0.3 + 0.4 * ((i * 7) % 3) / 2);
      }
      k.text(ctx, "WEB, VIA VPN OR TOR", web[0], web[1] + 52, RGB.cyan, 0.85, "center", 9);
      k.line(ctx, gate[0], gate[1], web[0] - 28, web[1], RGB.cyan, 0.3, 6, 1.4);
      // requests
      const n = Math.floor(t / EACH), u = (t % EACH) / EACH, [label, ok] = REQS[n % REQS.length];
      if (u < 0.45) {
        const v = k.ease(u / 0.45);
        k.dot(ctx, agent[0] + 26 + (gate[0] - agent[0] - 26) * v, gate[1], 3.2, ok ? RGB.cyan : RGB.rose, 1);
        k.text(ctx, label, agent[0] + 30, agent[1] - 34, RGB.ink, 0.8, "left", 10, 500);
      } else if (ok) {
        const v = (u - 0.45) / 0.55;
        k.glow(ctx, gate[0] + (web[0] - 28 - gate[0]) * v, gate[1], 2.6, RGB.cyan);
      } else {
        const v = (u - 0.45) / 0.55;
        k.ring(ctx, gate[0] - 4, gate[1], 4 + v * 24, RGB.rose, 1 - v, 4, 1.6, Math.PI / 2, Math.PI * 1.5);
        k.dot(ctx, gate[0] - 6 - v * 50, gate[1] + v * 10, 3, RGB.rose, 1 - v);
        k.text(ctx, "DENIED: YOUR NETWORK", gate[0] - 10, gate[1] + 34, RGB.rose, 1 - v * 0.6, "right", 9);
      }
      // the audit log under the wall: a line per request, encrypted
      const top = st.y + st.h * 0.74;
      k.text(ctx, "AUDIT LOG (ENCRYPTED)", wallX, top - 8, RGB.violet, 0.8, "center", 9);
      for (let i = 0; i < 4; i++) {
        const m = n - i;
        if (m < 0 || (i === 0 && u < 0.45)) continue;
        const okm = REQS[m % REQS.length][1];
        k.text(ctx, `${hex(m)} ${hex(m * 3)} ${okm ? "ok" : "no"}`, wallX, top + 12 + i * 14, okm ? RGB.ink : RGB.rose, 0.7 - i * 0.14, "center", 9, 500);
      }
    },
  });
})();
