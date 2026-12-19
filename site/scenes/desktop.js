// The desktop app: a window drawn in dots, conversations on the left,
// messages arriving on the right, and the tray keeping watch.
(() => {
  const PEOPLE = ["sam", "@team", "jo", "kim"];
  const MSGS = [[0, 0.62], [1, 0.44], [0, 0.5], [1, 0.7], [0, 0.36], [1, 0.54]];
  cloakScene(document.querySelector(".page-hero canvas"), {
    settle: 4200,
    draw(ctx, k, t, w, h, st) {
      const { RGB } = k;
      const ww = Math.min(st.w * 0.86, 440), wh = Math.min(st.h * 0.8, 290);
      const x = st.x + (st.w - ww) / 2 - (st.wide ? 10 : 0), y = st.y + (st.h - wh) / 2 - 8;
      // the window and its title bar
      k.rect(ctx, x, y, ww, wh, RGB.violet, 0.75, 5, 1.8);
      k.line(ctx, x, y + 22, x + ww, y + 22, RGB.violet, 0.45, 5, 1.4);
      [RGB.magenta, RGB.cyan, RGB.violet].forEach((c, i) => k.dot(ctx, x + 12 + i * 11, y + 11, 5, c, 0.85));
      k.text(ctx, "cloak", x + ww / 2, y + 15, RGB.ink, 0.7, "center", 10);
      // the rail of conversations
      const rw = ww * 0.3, active = Math.floor(t / 3600) % PEOPLE.length;
      k.line(ctx, x + rw, y + 22, x + rw, y + wh, RGB.violet, 0.35, 5, 1.4);
      PEOPLE.forEach((p, i) => {
        const ry = y + 44 + i * 30, on = i === active;
        if (on) { ctx.fillStyle = k.rgba(RGB.cyan, 0.1); ctx.fillRect(x + 4, ry - 12, rw - 8, 24); }
        k.dot(ctx, x + 16, ry, 8, on ? RGB.cyan : RGB.ink, on ? 0.9 : 0.35);
        k.text(ctx, p, x + 28, ry + 4, RGB.ink, on ? 1 : 0.55, "left", 10, on ? 700 : 500);
      });
      // messages: one arrives every 900 ms, the list scrolls
      const n = Math.floor(t / 900), cx0 = x + rw + 12, cw = ww - rw - 24;
      const show = Math.min(5, n + 1);
      for (let j = 0; j < show; j++) {
        const idx = n - (show - 1 - j), [side, frac] = MSGS[idx % MSGS.length];
        const age = t - idx * 900, rise = k.ease(age / 400);
        const bw = cw * frac, bx = side ? cx0 + cw - bw : cx0, by = y + wh - 40 - (show - 1 - j) * 40 + (1 - rise) * 10;
        if (by < y + 30) continue;
        const col = side ? RGB.cyan : RGB.magenta;
        k.rect(ctx, bx, by, bw, 24, col, 0.65 * rise, 5, 1.5);
        k.line(ctx, bx + 8, by + 12, bx + bw * 0.7, by + 12, RGB.ink, 0.35 * rise, 4, 1.4);
      }
      // the tray, keeping it running
      const tx = x + ww + (st.wide ? 34 : -18), ty = y + wh + 26;
      k.line(ctx, x + ww * 0.55, ty, Math.min(st.x + st.w - 6, tx + 30), ty, RGB.ink, 0.2, 5, 1.2);
      const pulse = 0.6 + 0.4 * Math.sin(t / 500);
      k.glow(ctx, tx, ty, 4, RGB.cyan, pulse);
      k.text(ctx, "VPN ON · CH", tx - 14, ty + 4, RGB.cyan, 0.85, "right", 10);
    },
  });
})();
