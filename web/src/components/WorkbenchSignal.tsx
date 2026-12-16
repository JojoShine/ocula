import { useId } from "react";
import { OculaLogo } from "./ui/OculaLogo";

// Isometric circuit traces are decorative, independent of monitoring data.
const traces = [
  "M-8 26H70L256 119", "M-8 68H98L236 137", "M0 185H77L233 107",
  "M80 234L210 169H240L302 138", "M124 -6L220 42V62L316 110",
  "M570 0L410 80H374L298 118", "M570 78H462L336 141",
  "M570 190H476L344 124", "M509 236L381 172H340L290 147",
  "M364 -15V35L306 64V110",
];
const nodes = [[98,68],[220,42],[142,152.5],[381,172],[462,78],[410,80],[476,190],[210,169],[364,35]];
const tile = "M-94 -5L-10 -47Q0 -52 10 -47L94 -5Q104 0 94 5L10 47Q0 52 -10 47L-94 5Q-104 0 -94 -5Z";

export function WorkbenchSignal() {
  const id = useId();
  return (
    <svg viewBox="0 0 560 220" fill="none" aria-hidden="true"
      className="workbench-signal pointer-events-none relative h-36 w-full sm:absolute sm:inset-y-0 sm:right-0 sm:h-full sm:w-1/2 sm:max-w-xl text-cyan-600 dark:text-cyan-400"
      preserveAspectRatio="xMidYMid slice">
      <defs>
        <pattern id={id+"grid"} width="64" height="32" patternUnits="userSpaceOnUse">
          <path d="M0 16L32 0L64 16L32 32Z" stroke="currentColor" strokeOpacity=".13" strokeWidth=".8"/>
          <circle cy="16" r="1.3" fill="currentColor" opacity=".48"/>
        </pattern>
        <radialGradient id={id+"light"}>
          <stop stopColor="#008cff" stopOpacity=".46"/>
          <stop offset="1" stopColor="#008cff" stopOpacity="0"/>
        </radialGradient>
        <linearGradient id={id+"surface"} x2=".4" y2="1">
          <stop stopColor="currentColor" stopOpacity=".28"/>
          <stop offset=".55" stopColor="#0284c7" stopOpacity=".07"/>
          <stop offset="1" stopColor="#0284c7" stopOpacity=".32"/>
        </linearGradient>
        <linearGradient id={id+"edge"}>
          <stop stopColor="#0284c7"/>
          <stop offset=".5" stopColor="#67e8f9"/>
          <stop offset="1" stopColor="#2563eb"/>
        </linearGradient>
      </defs>
      <rect width="560" height="220" fill={`url(#${id}grid)`}/>
      <ellipse cx="296" cy="124" rx="222" ry="124" fill={`url(#${id}light)`}/>
      {traces.map((path,i) => (
        <g key={path} stroke="currentColor">
          <path d={path} opacity=".4"/>
          <path d={path} pathLength="100" strokeWidth="1.6" strokeDasharray="8 92"
            className="workbench-pulse" style={{animationDelay: -(i * 1.7)+"s"}}/>
        </g>
      ))}
      {nodes.map(([x,y]) => (
        <g key={x} transform={`translate(${x} ${y})`}>
          <path d="M-9 0L0 -4.5L9 0V4L0 8.5L-9 4Z" className="fill-white dark:fill-slate-900" stroke="currentColor"/>
          <path d="M-9 0L0 4.5L9 0" stroke="currentColor"/>
          <circle r="2" fill="currentColor"/>
        </g>
      ))}
      <g transform="translate(294 90)">
        {[70, 58, 46, 34, 22, 10].map((y,i) => (
          <g key={y} transform={`translate(0 ${y})`}>
            <path d={tile} className="fill-white dark:fill-slate-900" fillOpacity={i===0 ? ".2" : ".84"}/>
            <path d={tile} fill={`url(#${id}surface)`} stroke={`url(#${id}edge)`}
              strokeWidth={i===3 ? 3 : 1.2} opacity={i===0 ? ".45" : "1"}/>
          </g>
        ))}
        <path d={tile} className="fill-white dark:fill-slate-900" stroke="currentColor" strokeWidth="1.5"/>
        <path d={tile} fill={`url(#${id}surface)`}/>
        <path d={tile} transform="scale(.89)" stroke="currentColor" strokeOpacity=".35"/>
        <g transform="scale(1 .72) translate(-42 -29)">
          <OculaLogo size={84}/>
        </g>
      </g>
    </svg>
  );
}
