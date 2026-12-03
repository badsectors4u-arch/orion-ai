import { useEffect, useRef } from "react";

/**
 * Interactive floating particle constellation backdrop matching orion1.me.
 * Adapts tints for Dark and Light themes and respects prefers-reduced-motion.
 */
export default function ConstellationBackground({ theme = "dark" }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    if (!ctx) return undefined;

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let vw = 0;
    let vh = 0;
    let particles = [];
    let rafId = 0;
    let resizeTimer = null;
    const pointer = { x: -9999, y: -9999, active: false };
    let connectDist = 150;
    const mouseDist = 175;

    const isLight = theme === "light";
    const tints = isLight
      ? ["37, 99, 235", "71, 85, 105", "22, 163, 74"]
      : ["95, 168, 255", "184, 212, 255", "61, 214, 140"];
    const linkRgb = isLight ? "37, 99, 235" : "95, 168, 255";
    const linkMaxAlpha = isLight ? 0.14 : 0.24;
    const mouseMaxAlpha = isLight ? 0.16 : 0.22;

    function createParticles() {
      particles = [];
      const isMobile = vw < 640;
      connectDist = isMobile ? 105 : 150;
      const area = vw * vh;
      const count = isMobile
        ? Math.max(22, Math.min(36, Math.floor(area / 12000)))
        : Math.max(46, Math.min(78, Math.floor(area / 18500)));

      for (let i = 0; i < count; i++) {
        const speedBase = isMobile ? 0.22 : 0.32;
        const angle = Math.random() * Math.PI * 2;
        const spd = (0.14 + Math.random() * 0.86) * speedBase;
        const tint = i % 9 === 0 ? tints[2] : i % 5 === 0 ? tints[1] : tints[0];
        particles.push({
          x: Math.random() * vw,
          y: Math.random() * vh,
          vx: Math.cos(angle) * spd,
          vy: Math.sin(angle) * spd,
          r: 1.1 + Math.random() * 1.4,
          alpha: (isLight ? 0.18 : 0.26) + Math.random() * (isLight ? 0.22 : 0.4),
          tint,
        });
      }
    }

    function resize() {
      vw = window.innerWidth;
      vh = window.innerHeight;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = vw * dpr;
      canvas.height = vh * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      createParticles();
    }

    function onResize() {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(resize, 150);
    }

    function onPointerMove(e) {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
      pointer.active = true;
    }

    function onPointerLeave() {
      pointer.active = false;
    }

    resize();
    window.addEventListener("resize", onResize);
    window.addEventListener("pointermove", onPointerMove, { passive: true });
    window.addEventListener("pointerleave", onPointerLeave);

    function drawFrame() {
      if (!document.hidden) {
        ctx.clearRect(0, 0, vw, vh);

        for (let i = 0; i < particles.length; i++) {
          const p = particles[i];
          if (!prefersReduced) {
            p.x += p.vx;
            p.y += p.vy;
            if (p.x < -24) p.x = vw + 24;
            else if (p.x > vw + 24) p.x = -24;
            if (p.y < -24) p.y = vh + 24;
            else if (p.y > vh + 24) p.y = -24;
          }

          let boost = 0;
          if (pointer.active) {
            const mdx = pointer.x - p.x;
            const mdy = pointer.y - p.y;
            const md = Math.sqrt(mdx * mdx + mdy * mdy);
            if (md < mouseDist) {
              boost = 1 - md / mouseDist;
              ctx.beginPath();
              ctx.moveTo(p.x, p.y);
              ctx.lineTo(pointer.x, pointer.y);
              ctx.strokeStyle = `rgba(${linkRgb}, ${(boost * mouseMaxAlpha).toFixed(3)})`;
              ctx.lineWidth = 0.9;
              ctx.stroke();
            }
          }

          ctx.beginPath();
          ctx.arc(p.x, p.y, p.r + boost * 0.8, 0, Math.PI * 2);
          ctx.fillStyle = `rgba(${p.tint}, ${Math.min(0.88, p.alpha + boost * 0.35).toFixed(2)})`;
          ctx.fill();
        }

        ctx.lineWidth = 0.9;
        for (let a = 0; a < particles.length; a++) {
          const pa = particles[a];
          for (let b = a + 1; b < particles.length; b++) {
            const pb = particles[b];
            const dx = pb.x - pa.x;
            if (dx > connectDist || dx < -connectDist) continue;
            const dy = pb.y - pa.y;
            if (dy > connectDist || dy < -connectDist) continue;
            const dist = Math.sqrt(dx * dx + dy * dy);
            if (dist < connectDist) {
              const lineAlpha = (1 - dist / connectDist) * linkMaxAlpha;
              ctx.beginPath();
              ctx.moveTo(pa.x, pa.y);
              ctx.lineTo(pb.x, pb.y);
              ctx.strokeStyle = `rgba(${linkRgb}, ${lineAlpha.toFixed(3)})`;
              ctx.stroke();
            }
          }
        }
      }

      if (!prefersReduced) {
        rafId = window.requestAnimationFrame(drawFrame);
      }
    }

    drawFrame();

    return () => {
      clearTimeout(resizeTimer);
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerleave", onPointerLeave);
    };
  }, [theme]);

  return <canvas ref={canvasRef} className="site-constellation-bg" aria-hidden="true" />;
}
