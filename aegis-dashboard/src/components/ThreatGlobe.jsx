import React, { useEffect, useMemo, useRef } from "react";

export default function ThreatGlobe() {
  const canvasRef = useRef(null);
  const wrapRef = useRef(null);
  const angleRef = useRef(0);
  const arcsRef = useRef([]);
  const rafRef = useRef(null);
  const lastSpawnRef = useRef(0);

  const points = useMemo(() => {
    const N = 460;
    const pts = [];
    for (let i = 0; i < N; i++) {
      const y = 1 - (i / (N - 1)) * 2;
      const radius = Math.sqrt(Math.max(0, 1 - y * y));
      const theta = Math.PI * (1 + Math.sqrt(5)) * i;
      const x = Math.cos(theta) * radius;
      const z = Math.sin(theta) * radius;
      pts.push({ x, y, z, threat: Math.random() < 0.035 });
    }
    return pts;
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    const ctx = canvas.getContext("2d");

    function resize() {
      const w = wrap.clientWidth;
      const h = wrap.clientHeight;
      canvas.width = w * window.devicePixelRatio;
      canvas.height = h * window.devicePixelRatio;
      canvas.style.width = w + "px";
      canvas.style.height = h + "px";
      ctx.setTransform(window.devicePixelRatio, 0, 0, window.devicePixelRatio, 0, 0);
    }
    resize();
    window.addEventListener("resize", resize);

    function frame(ts) {
      const w = wrap.clientWidth;
      const h = wrap.clientHeight;
      const cx = w / 2;
      const cy = h / 2;
      const R = Math.min(w, h) * 0.36;

      ctx.clearRect(0, 0, w, h);
      angleRef.current += 0.0016;
      const cosA = Math.cos(angleRef.current);
      const sinA = Math.sin(angleRef.current);

      ctx.strokeStyle = "rgba(99,102,241,0.10)";
      ctx.lineWidth = 1;
      for (let r = 1; r <= 3; r++) {
        ctx.beginPath();
        ctx.arc(cx, cy, (R * r) / 3 + 6, 0, Math.PI * 2);
        ctx.stroke();
      }

      const projected = points.map((p) => {
        const rx = p.x * cosA - p.z * sinA;
        const rz = p.x * sinA + p.z * cosA;
        return { sx: cx + rx * R, sy: cy + p.y * R, depth: rz, threat: p.threat };
      });

      projected.sort((a, b) => a.depth - b.depth);
      const threatScreenPts = [];

      projected.forEach((p) => {
        const front = (p.depth + 1) / 2;
        const alpha = 0.15 + front * 0.55;
        const size = p.threat ? 2.4 : 1.15 + front * 0.9;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, size, 0, Math.PI * 2);
        if (p.threat && front > 0.3) {
          ctx.fillStyle = `rgba(248,113,113,${alpha})`;
          threatScreenPts.push(p);
        } else {
          ctx.fillStyle = `rgba(129,140,248,${alpha})`;
        }
        ctx.fill();
      });

      if (ts - lastSpawnRef.current > 1400 && threatScreenPts.length > 1) {
        lastSpawnRef.current = ts;
        const a = threatScreenPts[Math.floor(Math.random() * threatScreenPts.length)];
        const b = threatScreenPts[Math.floor(Math.random() * threatScreenPts.length)];
        if (a !== b) arcsRef.current.push({ from: a, to: b, start: ts, dur: 1100 });
      }
      arcsRef.current = arcsRef.current.filter((arc) => ts - arc.start < arc.dur);

      arcsRef.current.forEach((arc) => {
        const p = Math.min(1, (ts - arc.start) / arc.dur);
        const midx = (arc.from.sx + arc.to.sx) / 2;
        const midy = (arc.from.sy + arc.to.sy) / 2 - 26;

        ctx.beginPath();
        ctx.moveTo(arc.from.sx, arc.from.sy);
        ctx.quadraticCurveTo(midx, midy, arc.to.sx, arc.to.sy);
        ctx.strokeStyle = "rgba(248,113,113,0.18)";
        ctx.lineWidth = 1;
        ctx.stroke();

        const t = p;
        const qx = (1 - t) * (1 - t) * arc.from.sx + 2 * (1 - t) * t * midx + t * t * arc.to.sx;
        const qy = (1 - t) * (1 - t) * arc.from.sy + 2 * (1 - t) * t * midy + t * t * arc.to.sy;
        ctx.beginPath();
        ctx.arc(qx, qy, 2.6, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(248,113,113,0.9)";
        ctx.shadowColor = "rgba(248,113,113,0.8)";
        ctx.shadowBlur = 8;
        ctx.fill();
        ctx.shadowBlur = 0;
      });

      rafRef.current = requestAnimationFrame(frame);
    }
    rafRef.current = requestAnimationFrame(frame);

    return () => {
      cancelAnimationFrame(rafRef.current);
      window.removeEventListener("resize", resize);
    };
  }, [points]);

  return (
    <div ref={wrapRef} className="relative w-full h-full">
      <canvas ref={canvasRef} className="absolute inset-0" />
    </div>
  );
}
