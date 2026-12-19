/* 黑客帝国数字雨背景。约 24fps，页面隐藏时暂停，系统开启“减少动态效果”时只画一帧静态画面。 */
(function () {
  "use strict";
  const cv = document.createElement("canvas");
  cv.id = "matrix-bg";
  cv.setAttribute("aria-hidden", "true");
  document.body.prepend(cv);
  const ctx = cv.getContext("2d");
  const GLYPHS = "ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜﾝ0123456789ABCDEF#$%&*+=<>";
  const FS = 16;
  const reduce = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  let cols = 0, drops = [], w = 0, h = 0;

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = innerWidth; h = innerHeight;
    cv.width = w * dpr; cv.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cols = Math.ceil(w / FS);
    drops = Array.from({ length: cols }, () => Math.random() * -h / FS);
    ctx.fillStyle = "#020503"; ctx.fillRect(0, 0, w, h);
  }

  function frame() {
    ctx.fillStyle = "rgba(2,5,3,0.09)";
    ctx.fillRect(0, 0, w, h);
    ctx.font = `${FS}px "JetBrains Mono","SF Mono",Menlo,monospace`;
    for (let i = 0; i < cols; i++) {
      const y = drops[i] * FS;
      if (y > 0) {
        const ch = GLYPHS[(Math.random() * GLYPHS.length) | 0];
        ctx.fillStyle = Math.random() < 0.06 ? "#d6ffe0" : "#00ff41";
        ctx.fillText(ch, i * FS, y);
      }
      if (y > h && Math.random() > 0.975) drops[i] = Math.random() * -20;
      drops[i] += 1;
    }
  }

  resize();
  addEventListener("resize", resize);
  if (reduce) { for (let i = 0; i < 60; i++) frame(); return; }
  let last = 0;
  (function loop(t) {
    requestAnimationFrame(loop);
    if (document.hidden || t - last < 42) return;
    last = t;
    frame();
  })(0);
})();
