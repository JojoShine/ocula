import React from "react";

export interface OculaLogoProps {
  size?: number;
  className?: string;
  showWordmark?: boolean;
  subtitle?: string;
}

/**
 * Ocula Brand Mark — Scheme A "PRISM OPTIC" (棱镜之瞳)
 * Flat architectural vector geometry: split pointed eyelid arcs, concentric inner brackets,
 * horizontal graph axis with outer/inner nodes, bold octagonal "O" iris, and cyan pupil core.
 */
export function OculaLogo({
  size = 36,
  className = "",
  showWordmark = false,
  subtitle,
}: OculaLogoProps) {
  const width = size;
  const height = Math.round((size * 44) / 64);

  const svgMark = (
    <svg
      width={width}
      height={height}
      viewBox="0 0 64 44"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden={showWordmark ? true : undefined}
      role={showWordmark ? undefined : "img"}
      aria-label={showWordmark ? undefined : "Ocula"}
      className={`shrink-0 text-slate-900 dark:text-white ${showWordmark ? "" : className}`}
    >
      {/* Split pointed outer eyelid arcs with clean top & bottom micro-gaps */}
      <path
        d="M6 22 Q16 7.5 28.5 5.5 M6 22 Q16 36.5 28.5 38.5 M35.5 5.5 Q48 7.5 58 22 M35.5 38.5 Q48 36.5 58 22"
        stroke="currentColor"
        strokeWidth="2.6"
        strokeLinecap="butt"
        strokeLinejoin="miter"
      />

      {/* Concentric inner bracket arcs hugging left & right wings */}
      <path
        d="M18.5 11.5 A13.5 13.5 0 0 0 18.5 32.5 M45.5 11.5 A13.5 13.5 0 0 1 45.5 32.5"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="butt"
      />

      {/* Cyan horizontal knowledge-graph axis lines, inner graph nodes, and pupil core */}
      <g className="text-cyan-600 dark:text-cyan-400">
        <line
          x1="8.2"
          y1="22"
          x2="21.2"
          y2="22"
          stroke="currentColor"
          strokeWidth="1.6"
        />
        <line
          x1="42.8"
          y1="22"
          x2="55.8"
          y2="22"
          stroke="currentColor"
          strokeWidth="1.6"
        />
        <circle cx="16" cy="22" r="2.1" fill="currentColor" />
        <circle cx="48" cy="22" r="2.1" fill="currentColor" />
        <circle data-pupil="" cx="32" cy="22" r="3.4" fill="currentColor" />
      </g>

      {/* Solid primary outer eye-corner nodes */}
      <circle cx="6" cy="22" r="2.6" fill="currentColor" />
      <circle cx="58" cy="22" r="2.6" fill="currentColor" />

      {/* Bold geometric octagonal "O" iris ring */}
      <polygon
        points="27.85,12 36.15,12 42,17.85 42,26.15 36.15,32 27.85,32 22,26.15 22,17.85"
        stroke="currentColor"
        strokeWidth="3.2"
        strokeLinejoin="miter"
        fill="none"
      />
    </svg>
  );

  if (!showWordmark) {
    return svgMark;
  }

  return (
    <div className={`inline-flex items-center gap-2.5 ${className}`}>
      {svgMark}
      <div className="min-w-0 leading-tight">
        <span className="block text-base font-bold tracking-[0.16em] text-slate-900 dark:text-white">
          OCULA
        </span>
        {subtitle && (
          <span className="mt-0.5 block truncate text-[11px] font-normal text-slate-500 dark:text-slate-400">
            {subtitle}
          </span>
        )}
      </div>
    </div>
  );
}

export default OculaLogo;
