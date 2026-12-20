// The private network: one program's connections fan out, each site
// through its own tunnel to its own exit; one goes through two providers.
(() => {
  const SITES = [
    ["github.com", "CH"], ["wikipedia.org", "IS"], ["crates.io", "SE"],
    ["example.com", "NL"], ["news.site", "FI"],
  ];
  cloakScene(document.querySelector(".page-hero canvas"), {
    settle: 2600,
    draw(ctx, k, t, w, h, st) {
      const { RGB } = k;
      const P = (fx, fy) => [st.x + fx * st.w, st.y + fy * st.h];
      const COLS = [RGB.cyan, RGB.magenta, RGB.violet];
      const you = P(0.1, 0.5);
      const n = SITES.length + 1;
      const active = Math.floor(t / 1300) % n;
      // the program, sealed in its own box
      k.rect(ctx, you[0] - 30, you[1] - 34, 60, 68, RGB.violet, 0.55, 6);
      k.text(ctx, "cloak run", you[0], you[1] - 44, RGB.violet, 0.85, "center", 10);
      k.glow(ctx, you[0], you[1], 4, RGB.cyan);
      k.text(ctx, "firefox", you[0], you[1] + 22, RGB.ink, 0.8, "center", 10, 500);
      const ex = st.wide ? 0.62 : 0.6;
      for (let i = 0; i < n; i++) {
        const y = 0.1 + (0.8 * i) / (n - 1);
        const exit = P(ex, y), col = COLS[i % 3], on = i === active;
        const hop = i === n - 1; // the last route: multihop through another provider
        const a = on ? 0.95 : 0.4;
        const from = [you[0] + 30, you[1]];
        if (hop) {
          const entry = P(0.36, 0.95);
          k.curveDots(ctx, from, entry, 0.1, RGB.acid, a * 0.8);
          k.curveDots(ctx, entry, exit, -0.12, col, a);
          k.rect(ctx, entry[0] - 6, entry[1] - 6, 12, 12, RGB.ink, on ? 0.9 : 0.5, 4, 1.4);
          k.text(ctx, "ENTRY", entry[0], entry[1] + 20, RGB.ink, on ? 0.9 : 0.5, "center", 10);
        } else {
          k.curveDots(ctx, from, exit, (i - 2) * 0.05, col, a);
        }
        // packets along the tunnel
        for (const off of [0, 0.5]) {
          const u = ((t / (on ? 900 : 1700)) + i * 0.23 + off) % 1;
          let p;
          if (hop) { const entry = P(0.36, 0.95); p = u < 0.5 ? k.curve(from, entry, 0.1, u * 2) : k.curve(entry, exit, -0.12, (u - 0.5) * 2); }
          else p = k.curve(from, exit, (i - 2) * 0.05, u);
          k.dot(ctx, p[0], p[1], on ? 3.2 : 2.4, k.mix(col, RGB.ink, 0.4), on ? 1 : 0.6);
        }
        ctx.strokeStyle = k.rgba(col, on ? 1 : 0.6); ctx.lineWidth = 1.5;
        ctx.strokeRect(exit[0] - 5, exit[1] - 5, 10, 10);
        if (on) k.glow(ctx, exit[0], exit[1], 3, col);
        const [site, cc] = hop ? ["two providers", "DE"] : SITES[i];
        k.text(ctx, site, exit[0] + 14, exit[1] + 4, RGB.ink, on ? 1 : 0.6, "left", 11, on ? 700 : 500);
        const sw = ctx.measureText(site).width;
        k.text(ctx, cc, exit[0] + 22 + sw, exit[1] + 4, col, on ? 1 : 0.7, "left", 11);
      }
    },
  });
})();
