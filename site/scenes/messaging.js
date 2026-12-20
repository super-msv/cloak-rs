// Messaging: a sealed envelope leaves one device, the relay in the middle
// only ever holds noise (and mailboxes whose names change), the other device
// opens it.
(() => {
  const HEX = "0123456789abcdef";
  const noise = (seed, n) => { let s = ""; for (let i = 0; i < n; i++) s += HEX[(Math.imul(seed + i * 7919, 2654435761) >>> 27) & 15]; return s; };
  const FILES = ["plans.pdf", "hi sam", "photo.jpg", "notes.md"];
  const TRIP = 4200;
  cloakScene(document.querySelector(".page-hero canvas"), {
    settle: 1700,
    draw(ctx, k, t, w, h, st) {
      const { RGB } = k;
      const P = (fx, fy) => [st.x + fx * st.w, st.y + fy * st.h];
      const a = P(0.1, 0.42), b = P(0.9, 0.42), r = P(0.5, 0.42);
      const dw = 44, dh = 66;
      // two devices
      for (const [[x, y], name, col] of [[a, "YOU", RGB.cyan], [b, "SAM", RGB.magenta]]) {
        k.rect(ctx, x - dw / 2, y - dh / 2, dw, dh, col, 0.75, 5, 1.8);
        k.dot(ctx, x, y + dh / 2 - 7, 3, col, 0.8);
        k.text(ctx, name, x, y - dh / 2 - 12, col, 0.95, "center", 10);
      }
      // the relay: a ring with noise in it
      const R = Math.min(st.h * 0.2, 58);
      k.ring(ctx, r[0], r[1], R, RGB.violet, 0.75, 6, 1.8);
      k.ring(ctx, r[0], r[1], R + 8, RGB.violet, 0.25, 9, 1.4, t / 3000, t / 3000 + Math.PI * 1.3);
      const tick = Math.floor(t / 140);
      for (let i = 0; i < 4; i++) k.text(ctx, noise(tick + i * 31, 6), r[0], r[1] - 16 + i * 12, RGB.violet, 0.35 + 0.15 * (i % 2), "center", 9, 500);
      k.text(ctx, "RELAY: CIPHERTEXT ONLY", r[0], r[1] + R + 24, RGB.violet, 0.9, "center", 10);
      // mailboxes under it, renamed every "day"
      const day = Math.floor(t / 5000);
      for (let i = 0; i < 3; i++) {
        const x = r[0] + (i - 1) * 52, y = r[1] + R + 44;
        k.rect(ctx, x - 22, y - 8, 44, 16, RGB.ink, 0.3, 4, 1.2);
        k.text(ctx, noise(day * 13 + i * 101, 4), x, y + 4, RGB.ink, 0.5, "center", 9, 500);
      }
      // paths
      k.curveDots(ctx, [a[0] + dw / 2, a[1]], [r[0] - R, r[1]], 0.12, RGB.cyan, 0.4, 24);
      k.curveDots(ctx, [r[0] + R, r[1]], [b[0] - dw / 2, b[1]], 0.12, RGB.magenta, 0.4, 24);
      // the envelope's trip: out, held at the relay, on to sam
      const n = Math.floor(t / TRIP), u = (t % TRIP) / TRIP, name = FILES[n % FILES.length];
      let pos, sealed = true;
      if (u < 0.35) pos = k.curve([a[0] + dw / 2, a[1]], [r[0] - R, r[1]], 0.12, k.ease(u / 0.35));
      else if (u < 0.55) pos = [r[0], r[1] - R - 22];
      else if (u < 0.88) pos = k.curve([r[0] + R, r[1]], [b[0] - dw / 2, b[1]], 0.12, k.ease((u - 0.55) / 0.33));
      else { pos = [b[0], b[1] - dh / 2 - 34]; sealed = false; }
      if (u < 0.06) k.text(ctx, name, a[0], a[1] + dh / 2 + 18, RGB.ink, 0.9, "center", 10, 500);
      const ew = 34, eh = 22, col = sealed ? RGB.cyan : RGB.magenta;
      ctx.save(); ctx.shadowColor = k.rgba(col, 0.9); ctx.shadowBlur = 12;
      ctx.strokeStyle = k.rgba(col, 0.95); ctx.lineWidth = 1.5;
      ctx.strokeRect(pos[0] - ew / 2, pos[1] - eh / 2, ew, eh);
      ctx.beginPath(); ctx.moveTo(pos[0] - ew / 2, pos[1] - eh / 2); ctx.lineTo(pos[0], pos[1] + 2); ctx.lineTo(pos[0] + ew / 2, pos[1] - eh / 2); ctx.stroke();
      ctx.restore();
      if (sealed) k.text(ctx, noise(tick, 4), pos[0], pos[1] + eh / 2 + 12, RGB.cyan, 0.7, "center", 9, 500);
      else k.text(ctx, name, pos[0], pos[1] + eh / 2 + 14, RGB.ink, 1, "center", 10);
    },
  });
})();
