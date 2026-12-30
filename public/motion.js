(() => {
  const preference = window.matchMedia('(prefers-reduced-motion: reduce)');
  const canvas = document.getElementById('meshCanvas');
  const stage = canvas?.closest('.visual-stage');
  const ctx = canvas?.getContext('2d');
  let phase = 'idle';
  let visible = true;
  let frame = 0;
  let last = 0;
  let elapsed = 0;
  let angle = 0;
  let width = 0;
  let height = 0;
  const rings = 72;
  const bands = 24;
  const points = Array.from({ length: rings }, (_, i) =>
    Array.from({ length: bands }, (_, j) => {
      const u = i * Math.PI * 2 / rings;
      const v = j * Math.PI * 2 / bands;
      const r = 1.12 + .43 * Math.cos(v);
      return [r * Math.cos(u), r * Math.sin(u), .43 * Math.sin(v)];
    })
  );
  const projected = Array.from({ length: rings }, () => Array.from({ length: bands }, () => [0, 0]));
  function resize() {
    if (!ctx || !stage) return;
    const rect = stage.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    width = rect.width;
    height = rect.height;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw();
  }
  function draw() {
    if (!width || !height) return;
    ctx.clearRect(0, 0, width, height);
    ctx.save();
    const scale = Math.min(width / 640, height / 350);
    ctx.translate((width - 640 * scale) / 2, (height - 350 * scale) / 2);
    ctx.scale(scale, scale);
    ctx.strokeStyle = 'rgba(139,188,255,.13)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let x = 0; x <= 640; x += 32) { ctx.moveTo(x, 0); ctx.lineTo(x, 350); }
    for (let y = 0; y <= 350; y += 32) { ctx.moveTo(0, y); ctx.lineTo(640, y); }
    ctx.stroke();
    ctx.save();
    ctx.translate(320, 175);
    ctx.rotate(-.24);
    ctx.strokeStyle = 'rgba(139,188,255,.34)';
    ctx.setLineDash([3, 5]);
    ctx.beginPath();
    ctx.ellipse(0, 0, 288, 123, 0, 0, Math.PI * 2);
    ctx.stroke();
    ctx.restore();
    const tilt = .91 + .09 * Math.sin(elapsed * .0006);
    const turn = -.35 + .2 * Math.sin(elapsed * .00042) + angle;
    const a = Math.cos(tilt), b = Math.sin(tilt);
    const c = Math.cos(turn), d = Math.sin(turn);
    const e = Math.cos(-.27), f = Math.sin(-.27);
    for (let i = 0; i < rings; i++) for (let j = 0; j < bands; j++) {
      const [x, y, z] = points[i][j];
      const y1 = y * a - z * b, z1 = y * b + z * a;
      const x2 = x * c + z1 * d, z2 = -x * d + z1 * c;
      const p = 1 / (1 + z2 * .09);
      projected[i][j][0] = 320 + (x2 * e - y1 * f) * 158 * p;
      projected[i][j][1] = 173 + (x2 * f + y1 * e) * 136 * p;
    }
    const gradient = ctx.createLinearGradient(80, 40, 550, 310);
    gradient.addColorStop(0, '#b9e3ff');
    gradient.addColorStop(.4, '#52aaff');
    gradient.addColorStop(.75, phase === 'success' ? '#64e9c4' : '#3476ff');
    gradient.addColorStop(1, '#789bff');
    ctx.strokeStyle = gradient;
    ctx.lineWidth = .85;
    function trace(sequence) {
      ctx.beginPath();
      sequence.forEach(([x, y], n) => n ? ctx.lineTo(x, y) : ctx.moveTo(x, y));
      ctx.closePath();
      ctx.stroke();
    }
    ctx.globalAlpha = .55;
    for (let i = 0; i < rings; i++) trace(projected[i]);
    ctx.globalAlpha = .72;
    for (let j = 0; j < bands; j++) trace(projected.map((row) => row[j]));
    ctx.restore();
  }
  function tick(now) {
    frame = 0;
    if (!visible || preference.matches) return;
    if (last && now - last < 30) {
      frame = requestAnimationFrame(tick);
      return;
    }
    const dt = last ? Math.min(now - last, 60) : 0;
    last = now;
    elapsed += dt;
    if (phase === 'checking') angle += dt * .002;
    else angle *= Math.pow(.97, dt / 33);
    draw();
    frame = requestAnimationFrame(tick);
  }
  function resume() {
    if (ctx && visible && !preference.matches && !frame) {
      last = 0;
      frame = requestAnimationFrame(tick);
    }
  }
  function pause() {
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    last = 0;
  }
  if (ctx && stage) {
    resize();
    stage.classList.add('canvas-ready');
    if ('ResizeObserver' in window) new ResizeObserver(resize).observe(stage);
    else window.addEventListener('resize', resize);
    if ('IntersectionObserver' in window) {
      new IntersectionObserver(([entry]) => {
        visible = entry.isIntersecting && !document.hidden;
        if (visible) resume(); else pause();
      }).observe(stage);
    }
    document.addEventListener('visibilitychange', () => {
      visible = !document.hidden && stage.getBoundingClientRect().bottom > 0 && stage.getBoundingClientRect().top < innerHeight;
      if (visible) resume(); else pause();
    });
    preference.addEventListener('change', () => {
      if (preference.matches) { pause(); draw(); } else resume();
    });
    window.addEventListener('meshx:verification', (event) => {
      phase = event.detail.phase;
      if (preference.matches) draw();
      else resume();
    });
    resume();
  }

  // Reveal content as it enters the viewport. Content remains visible without JavaScript.
  if ('IntersectionObserver' in window && !preference.matches) {
    const reveal = new IntersectionObserver((entries, observer) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-revealed');
          observer.unobserve(entry.target);
        }
      });
    }, { threshold: .12 });
    document.querySelectorAll('.feature-item, .price-card, .code-panel, .security-panel').forEach((item, index) => {
      if (item.getBoundingClientRect().top > innerHeight) {
        item.style.setProperty('--reveal-delay', (index % 4) * 65 + 'ms');
        item.classList.add('will-reveal');
        reveal.observe(item);
      }
    });
  }

  const site = document.getElementById('marketingSite');
  const progress = document.createElement('div');
  progress.className = 'page-progress';
  progress.setAttribute('aria-hidden', 'true');
  site?.appendChild(progress);
  const links = [...document.querySelectorAll('.site-links a')];
  let scheduled = false;
  function updateScroll() {
    scheduled = false;
    const max = document.documentElement.scrollHeight - innerHeight;
    progress.style.transform = 'scaleX(' + (max > 0 ? Math.min(1, scrollY / max) : 0) + ')';
    let current = '';
    for (const link of links) {
      const section = document.querySelector(link.getAttribute('href'));
      if (section && section.getBoundingClientRect().top < innerHeight * .38) current = link.hash;
    }
    links.forEach((link) => {
      if (link.hash === current) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
  }
  window.addEventListener('scroll', () => {
    if (!scheduled) { scheduled = true; requestAnimationFrame(updateScroll); }
  }, { passive: true });
  window.addEventListener('resize', updateScroll);
  updateScroll();
})();
