// The libraries: lines of code type themselves, and each one, finished,
// becomes a request that leaves through its own exit.
(() => {
  const LINES = [
    ["client.get(\"https://a.example\")", "CH"],
    ["s.get(\"https://b.example\")", "IS"],
    ["client.get(\"https://c.example\")", "SE"],
    ["cloak.send(\"report.pdf\")", "TOR"],
  ];
  const STEP = 1500;
  cloakScene(document.querySelector(".page-hero canvas"), {
    settle: 4 * STEP + 900,
    draw(ctx, k, t, w, h, st) {
      const { RGB } = k;
      const COLS = [RGB.cyan, RGB.magenta, RGB.violet, RGB.acid];
      const left = st.x + (st.wide ? st.w * 0.02 : 14), top = st.y + st.h * 0.18;
      const lh = Math.min(38, st.h * 0.17), fs = st.wide ? 12 : 10.5;
      const exX = st.x + st.w * (st.wide ? 0.86 : 0.88);
      const n = Math.floor(t / STEP);
      k.text(ctx, "your code", left, top - 22, RGB.ink, 0.45, "left", 10, 500);
      for (let i = 0; i < LINES.length; i++) {
        const [code, cc] = LINES[i], y = top + i * lh, col = COLS[i];
        // which run of this line is on screen: the newest that's started
        const run = Math.floor((n - i) / LINES.length) * LINES.length + i;
        const age = t - run * STEP;
        if (run < 0) continue;
        const typed = Math.min(code.length, Math.floor(age / 22));
        k.text(ctx, code.slice(0, typed), left, y, RGB.ink, 0.85, "left", fs, 500);
        ctx.font = `500 ${fs}px 'JetBrains Mono', ui-monospace, monospace`;
        const end = left + ctx.measureText(code).width + 10;
        const exit = [exX, st.y + st.h * (0.12 + 0.2 * i)];
        k.curveDots(ctx, [end, y - 4], exit, 0.08 * (i - 1.5), col, 0.28, 30);
        const fly = (age - code.length * 22) / 900;
        if (fly > 0 && fly < 1) {
          const p = k.curve([end, y - 4], exit, 0.08 * (i - 1.5), k.ease(fly));
          k.glow(ctx, p[0], p[1], 2.6, col);
        }
        const lit = fly >= 1 && fly < 3;
        ctx.strokeStyle = k.rgba(col, lit ? 1 : 0.5); ctx.lineWidth = 1.5;
        ctx.strokeRect(exit[0] - 5, exit[1] - 5, 10, 10);
        k.text(ctx, cc, exit[0] + 12, exit[1] + 4, col, lit ? 1 : 0.6, "left", 10);
      }
    },
  });
})();
