// cloak-code: the agent's tool calls run inside a dotted sandbox, in a
// terminal on your computer. A local model talks to it without leaving the
// machine; a cloud model is reached through the tunnel.
(() => {
  const CALLS = ["read src/main.rs", "edit src/net.rs", "run cargo test", "search \"socks5\"", "run cargo fmt"];
  const EACH = 1300;
  cloakScene(document.querySelector(".page-hero canvas"), {
    settle: 3 * EACH + 500,
    draw(ctx, k, t, w, h, st) {
      const { RGB } = k;
      // the machine
      const mw = Math.min(st.w * 0.66, 340), mh = Math.min(st.h * 0.86, 300);
      const mx = st.x + (st.wide ? st.w * 0.02 : 8), my = st.y + (st.h - mh) / 2;
      k.rect(ctx, mx, my, mw, mh, RGB.violet, 0.5, 6, 1.6);
      k.text(ctx, "YOUR COMPUTER", mx, my - 10, RGB.violet, 0.85, "left", 9);
      // the terminal, and the sandbox inside it
      const tw = mw * 0.62, th = mh * 0.62, tx = mx + 12, ty = my + 14;
      k.rect(ctx, tx, ty, tw, th, RGB.cyan, 0.55, 5, 1.5);
      k.text(ctx, "$ cloak-code", tx + 8, ty + 16, RGB.ink, 0.9, "left", 10, 600);
      const sx = tx + 8, sy = ty + 28, sw = tw - 16, sh = th - 36;
      k.rect(ctx, sx, sy, sw, sh, RGB.magenta, 0.8, 4, 1.6);
      k.text(ctx, "SANDBOX", sx + sw - 4, sy - 4, RGB.magenta, 0.9, "right", 8.5);
      const n = Math.floor(t / EACH), fs = st.wide ? 10 : 9;
      const rows = Math.max(1, Math.floor((sh - 8) / 15));
      for (let i = 0; i < rows; i++) {
        const m = n - (rows - 1 - i);
        if (m < 0) continue;
        const s = CALLS[m % CALLS.length], typed = i === rows - 1 ? Math.min(s.length, Math.floor((t - n * EACH) / 30)) : s.length;
        k.text(ctx, "› " + s.slice(0, typed), sx + 8, sy + 16 + i * 15, i === rows - 1 ? RGB.ink : RGB.ink, i === rows - 1 ? 1 : 0.5, "left", fs, 500);
      }
      // the local model: inside the machine, never in the tunnel
      const lx = mx + mw * 0.82, ly = ty + th * 0.4;
      k.rect(ctx, lx - 24, ly - 18, 48, 36, RGB.acid, 0.75, 4, 1.5);
      k.text(ctx, "LOCAL", lx, ly + 4, RGB.acid, 0.95, "center", 9);
      k.text(ctx, "MODEL", lx, ly + 30, RGB.acid, 0.7, "center", 8.5);
      k.line(ctx, tx + tw, ly, lx - 24, ly, RGB.acid, 0.5, 4, 1.4);
      const lu = (t % 1100) / 1100, lp = lu < 0.5 ? lu * 2 : 2 - lu * 2;
      k.dot(ctx, tx + tw + (lx - 24 - tx - tw) * lp, ly, 3, RGB.acid, 1);
      // the cloud model: out through the tunnel
      const exitY = my + mh * 0.82, cloud = [Math.min(st.x + st.w - 30, mx + mw + st.w * 0.26), exitY];
      k.line(ctx, tx + tw * 0.5, ty + th, tx + tw * 0.5, exitY, RGB.cyan, 0.4, 5, 1.4);
      k.line(ctx, tx + tw * 0.5, exitY, cloud[0] - 14, exitY, RGB.cyan, 0.6, 5, 2);
      k.text(ctx, "VPN / TOR", mx + mw + 8, exitY - 10, RGB.cyan, 0.9, "left", 9);
      ctx.strokeStyle = k.rgba(RGB.cyan, 0.9); ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(cloud[0], cloud[1], 12, 0, Math.PI * 2); ctx.stroke();
      k.text(ctx, "CLOUD", cloud[0], cloud[1] + 28, RGB.cyan, 0.9, "center", 9);
      const cu = (t % 1800) / 1800, path = tw * 0.5 + (cloud[0] - 14 - tx - tw * 0.5);
      const along = cu * path, px = along < 0 ? 0 : tx + tw * 0.5 + along;
      k.glow(ctx, Math.min(px, cloud[0] - 14), exitY, 2.6, RGB.cyan);
    },
  });
})();
