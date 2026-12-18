"use client";

import { useEffect, useRef, type RefObject } from "react";

type Pointer = { x: number; y: number };

export function LoginParticles({ pointer }: { pointer: RefObject<Pointer | null> }) {
  const canvas = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const surface = canvas.current;
    const ctx = surface?.getContext("2d");
    if (!surface || !ctx) return;

    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
    const dust = Array.from({ length: 320 }, () => ({
      x: Math.random(), y: Math.random(), phase: Math.random() * 2 * Math.PI,
    }));
    let width = 0, height = 0, time = 0, last = 0, frame = 0;
    let strength = 0;
    const focus = { x: 0, y: 0 };

    const dot = (x: number, y: number, radius: number, opacity: number) => {
      const dx = x - focus.x, dy = y - focus.y;
      const influence = strength * Math.max(0, 1 - (dx * dx + dy * dy) / (150 * 150)) ** 2;
      ctx.globalAlpha = Math.min(1, opacity + influence * .45);
      ctx.beginPath();
      ctx.arc(x + dx * influence * .45, y + dy * influence * .45, radius + influence * .6, 0, Math.PI * 2);
      ctx.fill();
    };

    const paint = () => {
      ctx.clearRect(0, 0, width, height);
      ctx.fillStyle = "#22d3ee";
      const target = reduced.matches ? null : pointer.current;
      if (target) {
        const ease = strength < .01 ? 1 : .2;
        focus.x += (target.x - focus.x) * ease;
        focus.y += (target.y - focus.y) * ease;
      }
      strength = reduced.matches ? 0 : strength + ((target ? 1 : 0) - strength) * .18;

      for (const p of dust) {
        const phase = p.phase + time * .55;
        dot(p.x * width + 12 * Math.cos(phase), p.y * height + 18 * Math.sin(phase),
          .55 + p.y * .7, .32 + .22 * Math.cos(phase));
      }

      // Offset each row's phase to fold a single sheet of points into a wave.
      const compact = width < 640;
      const center = height * (compact ? .14 : .54);
      const amplitude = Math.min(height * (compact ? .05 : .17), 180);
      const spacing = Math.max(9, width / 210);
      const layers = compact ? 4 : 8;
      for (let row = -layers; row <= layers; row++) {
        const layer = row / layers;
        const offset = (time * 8 + row * 1.5) % spacing;
        for (let x = offset - spacing; x < width + spacing; x += spacing) {
          const phase = x / width * 7 + time * .32;
          const wave = Math.sin(phase + layer * .8) + .42 * Math.cos(phase * 1.7 - time * .7 - layer);
          const y = center + amplitude * (wave + layer * .57);
          dot(x, y, 1.15 - .45 * Math.abs(layer), (.46 - .35 * Math.abs(layer)) * (.8 + .2 * Math.sin(phase)));
        }
      }
    };

    const animate = (now: number) => {
      if (now - last >= 1000 / 30 - 1) {
        time += Math.min(now - last, 64) / 1000;
        last = now;
        paint();
      }
      frame = requestAnimationFrame(animate);
    };

    const update = () => {
      cancelAnimationFrame(frame);
      if (document.hidden) return;
      width = surface.clientWidth;
      height = surface.clientHeight;
      if (!width || !height) return;
      const ratio = Math.min(window.devicePixelRatio, 1.5, Math.sqrt(4_000_000 / (width * height)));
      surface.width = Math.round(width * ratio);
      surface.height = Math.round(height * ratio);
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      paint();
      last = performance.now();
      if (!reduced.matches) frame = requestAnimationFrame(animate);
    };

    update();
    window.addEventListener("resize", update);
    document.addEventListener("visibilitychange", update);
    reduced.addEventListener("change", update);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("resize", update);
      document.removeEventListener("visibilitychange", update);
      reduced.removeEventListener("change", update);
    };
  }, [pointer]);

  return <canvas ref={canvas} aria-hidden="true" className="pointer-events-none fixed inset-0 h-full w-full opacity-60 dark:opacity-100" />;
}
