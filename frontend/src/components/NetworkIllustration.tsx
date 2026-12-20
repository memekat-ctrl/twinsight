import { useId } from "react";
import { TwinMark } from "./Logo";

function Glyph({ kind }: { kind: string }) {
  const s = { fill: "none", stroke: "#dfc9ff", strokeWidth: 2, strokeLinecap: "round" as const, strokeLinejoin: "round" as const };
  switch (kind) {
    case "shield": return <path d="M0-14 12-9v8c0 8-5 13-12 16C-7 12-12 7-12-1v-8Z" {...s} />;
    case "server": return <g {...s}><rect x="-13" y="-12" width="26" height="10" rx="2" /><rect x="-13" y="2" width="26" height="10" rx="2" /></g>;
    case "laptop": return <g {...s}><rect x="-11" y="-10" width="22" height="14" rx="2" /><path d="M-15 8h30" /></g>;
    case "switch": return <g {...s}><rect x="-14" y="-7" width="28" height="14" rx="3" /><path d="M-8 0h2M-2 0h2M4 0h2" /></g>;
    default: return <path d="M-12 6a7 7 0 0 1 1-13 9 9 0 0 1 17 1 6 6 0 0 1 1 12Z" {...s} />;
  }
}


/** Decorative snapshot network, built as SVG so it stays crisp at every size. */
export function NetworkIllustration() {
  const id = `network-${useId().replace(/:/g, "")}`;
  const tiles = [
    { x: 285, y: 88, glyph: "shield" }, { x: 112, y: 173, glyph: "switch" },
    { x: 481, y: 172, glyph: "server" }, { x: 141, y: 337, glyph: "laptop" },
    { x: 462, y: 344, glyph: "cloud" },
  ];
  return <svg viewBox="0 0 600 440" aria-hidden="true">
    <defs>
      <linearGradient id={`${id}-tile`} x1="0" y1="0" x2="1" y2="1">
        <stop stopColor="#343741" /><stop offset="1" stopColor="#1d1e24" />
      </linearGradient>
      <radialGradient id={`${id}-light`}><stop stopColor="#c4a1f5" stopOpacity=".22" /><stop offset="1" stopColor="#c4a1f5" stopOpacity="0" /></radialGradient>
    </defs>
    <ellipse cx="307" cy="255" rx="238" ry="166" fill={`url(#${id}-light)`} />
    <g fill="none" stroke="#535966" strokeWidth=".9">
      <path d="M285 88V37L241 10M112 173V105L310 220M481 172 538 138V66M141 337 67 381M462 344 529 386V425M310 220V390L270 414" opacity=".65" />
      <path d="M112 173 310 290 481 191M285 88V220L462 324M141 337 310 240 481 142M67 240 141 197M462 344 555 289V244" />
      <path d="M16 300 566 10M61 434 581 130M6 138 533 440" opacity=".18" />
    </g>
    {[ [241,10], [112,105], [538,66], [67,240], [555,244], [270,414], [310,390], [141,197] ].map(([x,y]) => <circle key={`${x}-${y}`} cx={x} cy={y} r="4" fill="#c4a1f5" />)}
    {tiles.map(t => <g key={t.glyph} transform={`translate(${t.x} ${t.y})`}>
      <path d="M-64 3 0 42 64 3V12L0 51-64 12Z" fill="#1d1e24" stroke="#343741" />
      <path d="M0-38 64 0Q67 3 64 6L0 44-64 6Q-67 3-64 0Z" fill={`url(#${id}-tile)`} stroke="#535966" strokeOpacity=".8" />
      <g transform="translate(0 0) scale(.85)"><Glyph kind={t.glyph} /></g>
    </g>)}
    <g transform="translate(307 249)">
      <path d="M-107 5 0 70 107 5V18L0 83-107 18Z" fill="#1d1e24" stroke="#343741" />
      <path d="M0-64 107 0Q111 4 107 8L0 72-107 8Q-111 4-107 0Z" fill={`url(#${id}-tile)`} stroke="#c4a1f5" strokeWidth="1.2" />
      <ellipse cx="0" cy="4" rx="64" ry="39" fill={`url(#${id}-light)`} />
      <g transform="translate(-37 -32) scale(1.15)"><TwinMark prefix={`${id}-mark`} /></g>
    </g>
  </svg>;
}
