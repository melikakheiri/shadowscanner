function animate() {
  let c = document.querySelector("#neon-model"),
    g = c.getContext("2d"),
    id = 0,
    { sin: S, cos: C, PI } = Math,
    T = 2 * PI;
  if (!g) return;
  function draw(t) {
    g.setTransform(2, 0, 0, 2, 580, 270);
    g.clearRect(-290, -135, 580, 270);
    g.globalCompositeOperation = "lighter";
    let a = t * 0.44 + 0.48,
      b = 0.34 + 0.22 * S(t * 0.67),
      ca = C(a),
      sa = S(a),
      cb = C(b),
      sb = S(b);
    function pt(x, y, z) {
      let X = x * ca + z * sa,
        Z = z * ca - x * sa,
        Y = y * cb - Z * sb,
        D = y * sb + Z * cb,
        k = 510 / (510 - D);
      return [X * k, Y * k, D];
    }
    function path(points, opacity, width = 1) {
      g.strokeStyle = "rgba(48,255,109," + opacity + ")";
      g.lineWidth = width;
      g.beginPath();
      for (let p of points) g.lineTo(p[0], p[1]);
      g.stroke();
    }
    function dot(p, r = 1) {
      let l = Math.min(1, Math.max(0.09, 0.48 + p[2] / 190));
      g.fillStyle = "rgba(66,255,120," + l + ")";
      g.fillRect(p[0] - r / 2, p[1] - r / 2, r, r);
    }
    for (let j = 0; j < 320; j++) {
      let x = ((j * 173.32 + t * 7) % 570) - 285,
        y = 128 * S(j * 34.7);
      dot([x, y, -66 + 25 * S(j + t)], j % 11 ? 1 : 2);
    }
    for (let j = 0; j < 4; j++) {
      let r = 124 + j * 15;
      g.beginPath();
      g.ellipse(
        0,
        7,
        r,
        r * 0.34,
        -0.24,
        t * 0.37 + j * 2,
        t * 0.37 + j * 2 + 5.25,
      );
      g.strokeStyle = j == 1 ? "#23ff7755" : "#28fc602d";
      g.lineWidth = 0.8;
      g.setLineDash(j % 2 ? [2, 5] : []);
      g.stroke();
      g.setLineDash([]);
      let u = t * 0.37 + j * 2,
        X = r * C(u),
        Y = r * 0.34 * S(u);
      dot([X * 0.971 + Y * 0.238, Y * 0.971 - X * 0.238, 95], 3);
    }
    function mesh(u, v) {
      let r = 91;
      if (id === 0 || id === 2 || id === 4) {
        let h = v / 2 - PI / 2;
        r += id === 4 ? 6 * S(u * 5 + t) * C(h * 6) : 0;
        return pt(r * C(h) * C(u), r * S(h), r * C(h) * S(u));
      }
      if (id === 3 || id === 6) {
        let z = v * 2.7 + t,
          rr = 41 + 8 * C(u);
        return pt(rr * C(z) + 9 * S(u), v * 36 - 113, rr * S(z));
      }
      if (id === 1 || id === 7) {
        let k = 1 / Math.max(Math.abs(C(u)), Math.abs(S(u))),
          q = (1 - Math.abs(v / PI - 1)) * 86;
        return pt(k * q * C(u), 105 * (v / PI - 1), k * q * S(u));
      }
      r = 72 + 18 * S(3 * u + t) * C(v * 2) + 7 * C(7 * v - t);
      return pt(r * S(v) * C(u), r * C(v), r * S(v) * S(u));
    }
    for (let j = 0; j <= 60; j++) {
      let v = (j * T) / 60,
        arr = [];
      for (let i = 0; i <= 120; i++) {
        let u = (i * T) / 120,
          p = mesh(u, v);
        arr.push(p);
        if (id === 3 || id === 6) {
          let z = v * 2.7 + t,
            rr = 41 + 8 * C(u),
            q = pt(-rr * C(z) + 9 * S(u), v * 36 - 113, -rr * S(z));
          dot(q, 1.4);
          if (i === 0 && j % 2 === 0) path([p, q], 0.55);
        }
        let land =
          S(u * 6 + 2 * C(v * 4)) +
          C(9 * v + S(u * 5)) +
          S(u * 17 + v * 7) * 0.4;
        dot(p, land > 0.53 && id !== 5 ? 2.05 : 0.78);
        if (i % 10 === 0 && j < 60) path([p, mesh(u, v + T / 60)], 0.24);
      }
      if (j % 3 === 0) path(arr, 0.22);
    }
    for (let j = 0; j < 10; j++) {
      let p = mesh(j * 4, j * 0.48 + 0.7),
        x = (p[0] > 0 ? 1 : -1) * (150 + j * 8),
        y = p[1] * 0.82;
      path([p, [x * 0.8, y], [x, y]], 0.21);
      dot(p, 4);
      dot([x, y, 90], 2);
      g.font = "9px monospace";
      g.fillStyle = "#50fa8d99";
      g.textAlign = x > 0 ? "left" : "right";
      g.direction = "ltr";
      g.fillText(
        "0x" + (342 + j * 71).toString(16).toUpperCase(),
        x + (x > 0 ? 6 : -6),
        y + 3,
      );
    }
    let y = 94 * S(t * 1.35);
    path(
      [
        [-113, y],
        [113, y],
      ],
      0.81,
      1.1,
    );
    let grad = g.createLinearGradient(0, y - 25, 0, y);
    grad.addColorStop(0, "#00ff4400");
    grad.addColorStop(1, "#00ff4435");
    g.fillStyle = grad;
    g.fillRect(-104, y - 25, 208, 25);
  }
  const control = document.querySelector(".motion-control");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  let paused = reduce.matches,
    visible = false,
    handle = 0,
    elapsed = 0,
    last = 0;
  function loop(now) {
    if (now - last >= 40) {
      elapsed += Math.min(now - last, 80);
      draw(elapsed / 1000 + 1);
      last = now;
    }
    handle = requestAnimationFrame(loop);
  }
  function update() {
    cancelAnimationFrame(handle);
    control.textContent = paused ? "▶ PLAY" : "Ⅱ PAUSE";
    control.setAttribute(
      "aria-label",
      document.documentElement.lang === "fa"
        ? paused
          ? "پخش حرکت"
          : "توقف حرکت"
        : control.textContent,
    );
    if (visible && !paused && !document.hidden)
      handle = requestAnimationFrame(loop);
  }
  function changeView() {
    const views = [
      "overview",
      "findings",
      "scans",
      "source",
      "targets",
      "assistant",
    ];
    id = Math.max(0, views.indexOf(location.hash.slice(2).split("?")[0]));
    document.querySelector(".system-id").textContent =
      "SYS.0" + (id + 1) + " // " + views[id].toUpperCase();
    draw(1 + elapsed / 1000);
    update();
  }
  control.onclick = () => {
    paused = !paused;
    update();
  };
  reduce.addEventListener("change", () => {
    paused = reduce.matches;
    update();
  });
  document.addEventListener("visibilitychange", update);
  window.addEventListener("hashchange", changeView);
  new MutationObserver(update).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["lang"],
  });
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    update();
  }).observe(c);
  changeView();
}
animate();
