// Security: layers drawn as rings around you. Threats come in from outside
// and stop at the layer meant for them.
(() => {
  const RINGS = [
    ["VAULT", "violet"], ["END TO END", "magenta"], ["TUNNEL", "cyan"], ["KILL SWITCH", "rose"],
  ];
  // [angle, which ring stops it, label]
  const THREATS = [[-2.4, 3, "network"], [-0.5, 2, "site"], [0.7, 1, "relay"], [2.3, 0, "stolen disk"], [3.4, 3, "leak"]];
  cloakScene(document.querySelector(".page-hero canvas"), {
    settle: 2900,
    draw(ctx, k, t, w, h, st) {
      const { RGB } = k;
      const cx = st.x + st.w * 0.5, cy = st.y + st.h * 0.5;
      const R = Math.min(st.w, st.h) * 0.46, radius = (i) => R * (0.28 + 0.24 * i);
      RINGS.forEach(([name, c], i) => {
        const r = radius(i), col = RGB[c], spin = (t / (9000 + i * 3000)) * (i % 2 ? -1 : 1);
        k.ring(ctx, cx, cy, r, col, 0.6, 6, 1.8, spin, spin + Math.PI * 1.75);
        k.text(ctx, name, cx + r * Math.cos(spin - 0.12), cy + r * Math.sin(spin - 0.12) + 4, col, 0.9, "center", 9);
      });
      k.glow(ctx, cx, cy, 4, RGB.ink);
      k.text(ctx, "YOU", cx, cy + 20, RGB.ink, 0.9, "center", 10);
      // threats: each comes in, stops at its ring, flashes, fades
      const LOOP = 5200;
      THREATS.forEach(([ang, ring, label], j) => {
        const u = ((t + j * 1040) % LOOP) / LOOP;
        const stop = radius(ring) + 6, far = R * 1.25;
        const a = ang + 0.15 * Math.sin(t / 4000 + j);
        const d = u < 0.5 ? far - (far - stop) * k.ease(u / 0.5) : stop;
        const x = cx + d * Math.cos(a), y = cy + d * Math.sin(a);
        const fade = u < 0.5 ? 1 : 1 - (u - 0.5) / 0.5;
        k.dot(ctx, x, y, 3.2, RGB.rose, fade);
        if (u >= 0.5) k.ring(ctx, x, y, 4 + (u - 0.5) * 40, RGB.rose, fade * 0.8, 4, 1.6);
        if (u > 0.3) k.text(ctx, label, x + 10 * Math.cos(a), y + 10 * Math.sin(a) + 4, RGB.rose, fade, Math.cos(a) < 0 ? "right" : "left", 9, 500);
      });
    },
  });
})();
