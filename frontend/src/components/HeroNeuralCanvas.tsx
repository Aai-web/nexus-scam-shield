import { useEffect, useRef } from "react";

interface NodePoint {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  alpha: number;
}

interface BinaryBit {
  xRatio: number;
  yRatio: number;
  text: string;
  opacity: number;
  flickerOffset: number;
}

const BINARY_SNIPPETS = [
  "01  110010  001",
  "111000  0101  00",
  "01100  0010101",
  "11110  0010  101",
  "1110000  0001",
  "110100  0000  11",
  "0001  01011  00",
  "01  00110  1010",
  "10110  01  001",
  "01001  11  010",
];

export function HeroNeuralCanvas() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    let animId = 0;
    let width = 0;
    let height = 0;
    const mouse = { x: -9999, y: -9999 };

    const nodes: NodePoint[] = Array.from({ length: 68 }, (_, idx) => {
      // Bias density smoothly toward center-right bridge while extending sparsely left
      const xBias = idx < 50 ? 0.34 + Math.random() * 0.64 : 0.04 + Math.random() * 0.32;
      return {
        x: xBias,
        y: 0.08 + Math.random() * 0.84,
        vx: (Math.random() - 0.5) * 0.00022,
        vy: (Math.random() - 0.5) * 0.00022,
        r: 1.1 + Math.random() * 1.5,
        alpha: 0.25 + Math.random() * 0.55,
      };
    });

    const bits: BinaryBit[] = Array.from({ length: 18 }, (_, i) => ({
      xRatio: i < 13 ? 0.22 + (i % 5) * 0.08 + Math.random() * 0.04 : 0.84 + Math.random() * 0.12,
      yRatio: 0.12 + ((i * 0.075) % 0.78),
      text: BINARY_SNIPPETS[i % BINARY_SNIPPETS.length],
      opacity: i < 13 ? 0.12 + (i % 4) * 0.05 : 0.14,
      flickerOffset: i * 17,
    }));

    function resize() {
      if (!canvas) return;
      const parent = canvas.parentElement;
      if (!parent) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = parent.clientWidth;
      height = parent.clientHeight;
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      ctx!.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function onPointerMove(e: PointerEvent) {
      if (!canvas) return;
      const rect = canvas.getBoundingClientRect();
      mouse.x = e.clientX - rect.left;
      mouse.y = e.clientY - rect.top;
    }

    function onPointerLeave() {
      mouse.x = -9999;
      mouse.y = -9999;
    }

    resize();
    const ro = new ResizeObserver(resize);
    if (canvas.parentElement) ro.observe(canvas.parentElement);
    const parentEl = canvas.parentElement;
    parentEl?.addEventListener("pointermove", onPointerMove);
    parentEl?.addEventListener("pointerleave", onPointerLeave);

    let frame = 0;

    function draw() {
      if (!ctx || width === 0 || height === 0) return;
      ctx.clearRect(0, 0, width, height);
      frame += 1;

      // 1. Horizontal cyan dashed data tracks & binary telemetry blending into left/right edges
      ctx.font = '11px "IBM Plex Mono", ui-monospace, monospace';
      ctx.textBaseline = "middle";
      for (let i = 0; i < bits.length; i++) {
        const b = bits[i];
        const bx = b.xRatio * width;
        const by = b.yRatio * height;

        // Subtle horizontal dashed stream line fading toward left edge (Sovereign Gold + Terracotta shimmer)
        const lineGrad = ctx.createLinearGradient(bx - 160, by, bx + 180, by);
        lineGrad.addColorStop(0, "rgba(234, 179, 8, 0)");
        lineGrad.addColorStop(0.55, `rgba(234, 179, 8, ${b.opacity * 0.78})`);
        lineGrad.addColorStop(1, "rgba(249, 115, 22, 0)");
        ctx.strokeStyle = lineGrad;
        ctx.lineWidth = 0.75;
        ctx.setLineDash([2, 6]);
        ctx.beginPath();
        ctx.moveTo(bx - 130, by + 9);
        ctx.lineTo(bx + 170, by + 9);
        ctx.stroke();
        ctx.setLineDash([]);

        // Occasional subtle bit toggle so telemetry feels alive
        let str = b.text;
        if (!prefersReduced && (frame + b.flickerOffset) % 90 === 0) {
          const idx = (frame + i) % str.length;
          if (str[idx] === "0" || str[idx] === "1") {
            b.text = `${str.slice(0, idx)}${str[idx] === "0" ? "1" : "0"}${str.slice(idx + 1)}`;
            str = b.text;
          }
        }

        const edgeFade = Math.min(1, Math.max(0.15, b.xRatio * 1.4));
        ctx.fillStyle = `rgba(253, 230, 138, ${b.opacity * edgeFade})`;
        ctx.fillText(str, bx, by);
      }

      // 2. Update & draw wireframe constellation nodes + bridging edges
      const pxCoords: { x: number; y: number; r: number; alpha: number }[] = [];
      for (const n of nodes) {
        if (!prefersReduced) {
          n.x += n.vx;
          n.y += n.vy;
          if (n.x < 0.03 || n.x > 0.98) n.vx *= -1;
          if (n.y < 0.06 || n.y > 0.94) n.vy *= -1;
        }
        const px = n.x * width;
        const py = n.y * height;
        // Smooth edge opacity falloff at top, bottom, and extreme left
        const vEdge = Math.sin(Math.min(1, Math.max(0, n.y)) * Math.PI);
        const lEdge = Math.min(1, n.x * 1.9);
        pxCoords.push({ x: px, y: py, r: n.r, alpha: n.alpha * vEdge * lEdge });
      }

      const maxDist = Math.min(135, Math.max(85, width * 0.1));
      ctx.lineWidth = 0.75;
      for (let i = 0; i < pxCoords.length; i++) {
        const a = pxCoords[i];
        for (let j = i + 1; j < pxCoords.length; j++) {
          const b = pxCoords[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const d = Math.hypot(dx, dy);
          if (d < maxDist) {
            const strength = (1 - d / maxDist) * Math.min(a.alpha, b.alpha) * 0.44;
            ctx.strokeStyle = `rgba(234, 179, 8, ${strength})`;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }

        // Subtle interactive link toward cursor (Terracotta Coral bridge)
        const md = Math.hypot(a.x - mouse.x, a.y - mouse.y);
        if (md < 145) {
          const ms = (1 - md / 145) * a.alpha * 0.68;
          ctx.strokeStyle = `rgba(249, 115, 22, ${ms})`;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(mouse.x, mouse.y);
          ctx.stroke();
        }
      }

      for (const p of pxCoords) {
        ctx.fillStyle = `rgba(250, 204, 21, ${p.alpha * 0.95})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fill();
      }

      if (!prefersReduced) {
        animId = window.requestAnimationFrame(draw);
      }
    }

    draw();

    return () => {
      if (animId) window.cancelAnimationFrame(animId);
      ro.disconnect();
      parentEl?.removeEventListener("pointermove", onPointerMove);
      parentEl?.removeEventListener("pointerleave", onPointerLeave);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 z-[2] w-full h-full mix-blend-screen"
    />
  );
}
