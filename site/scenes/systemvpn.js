// The system VPN: the whole machine inside a dotted wall. Apps get out
// only through the tunnel; a leak bounces off the wall. Every so often the
// VPN drops, and the wall holds: everything waits, nothing leaks.
(() => {
  const APPS = ["firefox", "git", "mail", "ssh", "steam", "code"];
  const CYCLE = 12000, DOWN = [8200, 11200]; // the VPN is down in this window of each cycle
  cloakScene(document.querySelector(".page-hero canvas"), {
    settle: 4650,
    draw(ctx, k, t, w, h, st) {
      const { RGB } = k;
      const c = t % CYCLE, down = c > DOWN[0] && c < DOWN[1];
      const wall = down ? RGB.rose : RGB.violet;
      // the machine
      const bw = Math.min(st.w * 0.6, 360), bh = Math.min(st.h * (st.wide ? 0.8 : 0.66), 300);
      const bx = st.x + st.w * (st.wide ? 0.08 : 0.06), by = st.y + (st.h - bh) / 2;
      k.rect(ctx, bx, by, bw, bh, wall, down ? 0.95 : 0.7, 6, 2);
      k.rect(ctx, bx - 6, by - 6, bw + 12, bh + 12, wall, down ? 0.45 : 0.22, 9, 1.4);
      k.text(ctx, down ? "KILL SWITCH: HOLDING" : "YOUR COMPUTER", bx, by - 16, wall, 0.95, "left", 10);
      // the gate: the only way out, the tunnel
      const gx = bx + bw, gy = by + bh * 0.5;
      const vpn = [Math.min(st.x + st.w - 40, gx + st.w * 0.3), gy];
      k.line(ctx, gx, gy, vpn[0], vpn[1], RGB.cyan, down ? 0.15 : 0.7, 5, 2);
      ctx.strokeStyle = k.rgba(down ? RGB.rose : RGB.cyan, 0.9); ctx.lineWidth = 1.5;
      ctx.strokeRect(vpn[0] - 7, vpn[1] - 7, 14, 14);
      k.text(ctx, down ? "VPN DOWN" : "VPN", vpn[0], vpn[1] + 26, down ? RGB.rose : RGB.cyan, 0.95, "center", 10);
      if (!down) k.glow(ctx, vpn[0], vpn[1], 3, RGB.cyan);
      // the apps, in a grid
      const cols = 3, rows = 2;
      const app = (i) => [bx + bw * (0.2 + (0.3 * (i % cols))), by + bh * (0.32 + 0.38 * Math.floor(i / cols))];
      APPS.forEach((name, i) => {
        const [x, y] = app(i);
        k.rect(ctx, x - 11, y - 11, 22, 22, RGB.ink, 0.5, 4, 1.4);
        k.text(ctx, name, x, y + 24, RGB.ink, 0.6, "center", 9, 500);
      });
      // traffic: each app in turn sends through the gate, and on through the tunnel
      for (let j = 0; j < 4; j++) {
        const u = ((t / 1600) + j * 0.25) % 1, i = (Math.floor(t / 1600 + j * 0.25) * 5 + j) % APPS.length;
        const [x, y] = app(i);
        if (u < 0.5) {
          const v = u * 2, px = x + (gx - x) * v, py = y + (gy - y) * v;
          if (down && v > 0.85) continue; // waits at the wall
          k.dot(ctx, px, py, 3, RGB.cyan, 0.9);
        } else if (!down) {
          const v = (u - 0.5) * 2;
          k.dot(ctx, gx + (vpn[0] - gx) * v, gy, 3.2, k.mix(RGB.cyan, RGB.ink, 0.4), 1);
        }
      }
      // a leak: something tries the wall directly, and bounces
      const lu = (t % 3000) / 3000;
      const [lx, ly] = app(4), hit = [bx + bw * 0.62, by + bh];
      if (lu < 0.45) {
        const v = k.ease(lu / 0.45);
        k.dot(ctx, lx + (hit[0] - lx) * v, ly + (hit[1] - ly) * v, 3, RGB.rose, 1);
      } else {
        const v = (lu - 0.45) / 0.55;
        k.ring(ctx, hit[0], hit[1], 6 + v * 26, RGB.rose, (1 - v) * 0.9, 5, 1.8, Math.PI, Math.PI * 2);
        k.dot(ctx, hit[0] - v * 18, hit[1] - v * 30, 2.6, RGB.rose, 1 - v);
        k.text(ctx, "BLOCKED", hit[0] + 12, hit[1] + 18, RGB.rose, Math.min(1, (1 - v) * 1.6), "left", 10);
      }
    },
  });
})();
