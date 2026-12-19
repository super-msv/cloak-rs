// Install: `cargo install cloak-cli` types itself, the crates compile and
// stack up, and the one program they make lights up.
(() => {
  const CMD = "cargo install cloak-cli";
  const CRATES = ["cloak-netstack", "cloak-policy", "cloak-reqwest", "cloak-send", "cloak-curl", "cloak-tunnel", "cloak-vpn", "cloak-cli"];
  const LOOP = 10000, TYPE = 45, EACH = 520;
  cloakScene(document.querySelector(".page-hero canvas"), {
    settle: 6400,
    draw(ctx, k, t, w, h, st) {
      const { RGB } = k;
      const COLS = [RGB.cyan, RGB.magenta, RGB.violet];
      const c = t % LOOP;
      const tw = Math.min(st.w * (st.wide ? 0.62 : 0.58), 330), th = Math.min(st.h * 0.7, 230);
      const tx = st.x + (st.wide ? st.w * 0.02 : 10), ty = st.y + (st.h - th) / 2;
      // the terminal
      k.rect(ctx, tx, ty, tw, th, RGB.cyan, 0.6, 5, 1.6);
      k.line(ctx, tx, ty + 20, tx + tw, ty + 20, RGB.cyan, 0.35, 5, 1.3);
      k.text(ctx, "~", tx + 10, ty + 14, RGB.cyan, 0.7, "left", 10);
      const fs = st.wide ? 11 : 9.5;
      const typed = Math.min(CMD.length, Math.floor(c / TYPE));
      k.text(ctx, "$ " + CMD.slice(0, typed), tx + 10, ty + 42, RGB.ink, 0.95, "left", fs, 600);
      const start = CMD.length * TYPE + 300, done = Math.floor((c - start) / EACH);
      const lines = [];
      for (let i = 0; i < Math.min(done, CRATES.length); i++) lines.push(["Compiling " + CRATES[i], RGB.ink, 0.55]);
      if (done >= CRATES.length) lines.push(["Installed ~/.cargo/bin/cloak", RGB.cyan, 1]);
      const maxl = Math.floor((th - 60) / 16);
      lines.slice(-maxl).forEach(([s, col, a], i) => k.text(ctx, s, tx + 10, ty + 62 + i * 16, col, a, "left", fs, 500));
      // the crates, stacking
      const sx = tx + tw + (st.wide ? 40 : 14), bwid = Math.min(st.x + st.w - sx - 8, st.wide ? 150 : 120), bh = Math.min(20, (th - 30) / CRATES.length - 4);
      const base = ty + th;
      for (let i = 0; i < Math.min(done + 1, CRATES.length); i++) {
        const fall = i < done ? 1 : k.ease(((c - start) % EACH) / EACH);
        if (c < start) break;
        const y = base - (i + 1) * (bh + 4), from = ty - 30;
        const yy = from + (y - from) * fall, col = COLS[i % 3];
        k.rect(ctx, sx, yy, bwid, bh, col, 0.75 * fall + 0.2, 4, 1.4);
        if (bwid > 90) k.text(ctx, CRATES[i], sx + bwid / 2, yy + bh / 2 + 3.5, col, 0.9 * fall, "center", 9, 500);
      }
      if (done >= CRATES.length) {
        const top = base - CRATES.length * (bh + 4) - 22;
        k.glow(ctx, sx + bwid / 2, top, 5, RGB.cyan, 0.7 + 0.3 * Math.sin(t / 300));
        k.text(ctx, "cloak", sx + bwid / 2, top - 12, RGB.cyan, 1, "center", 11);
      }
    },
  });
})();
