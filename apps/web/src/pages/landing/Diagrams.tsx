/**
 * Three small side views of the hero's nets, one per verb. Ink = the lattice key, lime = the hash
 * reserve, hollow 30% ink = cut away. Only "Prove" moves, and only while it is on screen.
 */

const W = 300;
const H = 132;

/** a strand sagging between two pins, as an SVG path and evenly spaced knots */
function strand(y: number, sag: number, x0 = 18, x1 = W - 18) {
  const mid = (x0 + x1) / 2;
  const d = `M${x0} ${y} Q${mid} ${y + sag * 2} ${x1} ${y}`;
  const at = (t: number) => {
    const x = (1 - t) * (1 - t) * x0 + 2 * (1 - t) * t * mid + t * t * x1;
    const yy = (1 - t) * (1 - t) * y + 2 * (1 - t) * t * (y + sag * 2) + t * t * y;
    return { x, y: yy };
  };
  return { d, at, x0, x1 };
}

// knot offsets for the hash strands: fixed, irregular (they stand in for SHA-256 positions)
const JIT = [0.0, 0.07, 0.11, 0.2, 0.26, 0.31, 0.4, 0.43, 0.52, 0.58, 0.63, 0.71, 0.77, 0.81, 0.9, 0.94, 1];
const JIT2 = [0.0, 0.05, 0.13, 0.17, 0.24, 0.33, 0.37, 0.46, 0.5, 0.56, 0.66, 0.69, 0.75, 0.84, 0.88, 0.96, 1];

function Lattice({ y, sag, cut = false, drop = 0 }: { y: number; sag: number; cut?: boolean; drop?: number }) {
  const a = strand(y + drop, sag);
  const b = strand(y - 7 + drop, sag * 0.9, 26, W - 26);
  const n = 17;
  const knots = Array.from({ length: n }, (_, i) => i / (n - 1));
  return (
    <g opacity={cut ? 0.3 : 1} className={cut ? "dg-cut" : undefined}>
      <path d={b.d} fill="none" stroke="var(--ink)" strokeOpacity={0.35} strokeWidth={0.8} strokeDasharray={cut ? "2 3" : undefined} />
      <path d={a.d} fill="none" stroke="var(--ink)" strokeOpacity={0.8} strokeWidth={1} strokeDasharray={cut ? "2 3" : undefined} />
      {knots.map((t) => {
        const p = a.at(t);
        const q = b.at(t);
        return <line key={t} x1={p.x} y1={p.y} x2={q.x} y2={q.y} stroke="var(--ink)" strokeOpacity={0.3} strokeWidth={0.8} />;
      })}
      {knots.map((t) => {
        const p = a.at(t);
        return <circle key={t} cx={p.x} cy={p.y} r={1.3} fill="var(--ink)" fillOpacity={0.75} />;
      })}
      {[a.x0, a.x1].map((x) => (
        <circle
          key={x}
          cx={x}
          cy={y + drop}
          r={2.6}
          fill={cut ? "none" : "var(--ink)"}
          stroke="var(--ink)"
          strokeWidth={cut ? 1 : 0}
        />
      ))}
    </g>
  );
}

function Hash({ y, sag, faint = false, glow = false }: { y: number; sag: number; faint?: boolean; glow?: boolean }) {
  const a = strand(y, sag, 22, W - 22);
  const knots = faint ? JIT2 : JIT;
  const col = faint ? "var(--accent-tint)" : "var(--accent)";
  return (
    <g>
      <path d={a.d} fill="none" stroke={col} strokeOpacity={faint ? 0.35 : glow ? 0.85 : 0.6} strokeWidth={faint ? 0.8 : 1} />
      {knots.map((t) => {
        const p = a.at(t);
        return (
          <g key={t}>
            {glow && <circle cx={p.x} cy={p.y} r={4.5} fill="var(--accent)" fillOpacity={0.12} />}
            <circle cx={p.x} cy={p.y} r={1.4} fill={col} fillOpacity={faint ? 0.5 : 0.95} />
          </g>
        );
      })}
    </g>
  );
}

function Coins({ cx, base, cut = false }: { cx: number; base: number; cut?: boolean }) {
  const pos = [
    [-12, 0], [-4, 0], [4, 0], [12, 0], [-8, -3.6], [0, -3.6], [8, -3.6], [-4, -7.2], [4, -7.2], [0, -10.8],
  ];
  return (
    <g>
      {pos.map(([dx, dy], i) => (
        <ellipse
          key={i}
          cx={cx + dx}
          cy={base + dy}
          rx={4}
          ry={2.1}
          fill="var(--ink)"
          fillOpacity={cut ? 0.6 : 0.92}
          stroke="var(--ground)"
          strokeWidth={0.7}
        />
      ))}
    </g>
  );
}

function Label({ x, y, children, tone = "muted", anchor = "start" }: { x: number; y: number; children: string; tone?: "muted" | "ink" | "acc"; anchor?: "start" | "end" | "middle" }) {
  const fill = tone === "acc" ? "var(--accent)" : tone === "ink" ? "var(--ink)" : "var(--muted)";
  return (
    <text x={x} y={y} fill={fill} fontSize={10.5} fontFamily="var(--font)" fontWeight={500} textAnchor={anchor}>
      {children}
    </text>
  );
}

export function HoldDiagram() {
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="dg" role="img" aria-label="Coins rest on the lattice key, above two hash-based reserve keys.">
      <Hash y={102} sag={7} faint />
      <Hash y={84} sag={8} />
      <Lattice y={40} sag={10} />
      <Coins cx={150} base={57} />
      <Label x={18} y={18} tone="ink">Main · ML-DSA-87 · QoreX</Label>
      <Label x={W - 18} y={128} tone="acc" anchor="end">Reserve · SLH-DSA · paper phrase</Label>
    </svg>
  );
}

export function ProveDiagram() {
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="dg dg-prove" role="img" aria-label="A forged signature strikes the public canary; the canary dies.">
      <Hash y={102} sag={7} faint />
      <Hash y={84} sag={8} />
      <Lattice y={40} sag={10} />
      <Coins cx={150} base={57} />
      {/* canary on a stalk above the left pin */}
      <line x1={18} y1={40} x2={18} y2={20} stroke="var(--ink)" strokeOpacity={0.5} />
      <circle className="dg-canary" cx={18} cy={16} r={4.5} />
      <circle className="dg-ring" cx={18} cy={16} r={4.5} fill="none" stroke="var(--ink)" />
      <g className="dg-streak">
        <rect x={-6} y={13} width={6} height={6} fill="var(--ink)" />
        <line x1={-60} y1={16} x2={-6} y2={16} stroke="var(--ink)" strokeOpacity={0.6} strokeWidth={1.2} />
      </g>
      <Label x={30} y={19} tone="ink">canary · nobody holds the key</Label>
    </svg>
  );
}

export function CutDiagram() {
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="dg" role="img" aria-label="The lattice key is cut away; the coins rest on the hash reserve.">
      <Lattice y={40} sag={10} cut />
      <Hash y={102} sag={7} faint />
      <Hash y={88} sag={9} glow />
      <Coins cx={150} base={102} />
      <circle cx={18} cy={16} r={4.5} fill="none" stroke="var(--ink)" strokeOpacity={0.3} />
      <Label x={18} y={128} tone="acc">reserve carries · none lost</Label>
    </svg>
  );
}

/** Twenty dots = one vault's money; `lost` of them gone, `locked` = frozen. */
export function Purse({ lost, locked = false, label }: { lost: number; locked?: boolean; label: string }) {
  const n = 20;
  return (
    <svg viewBox="0 0 200 12" className="purse" role="img" aria-label={label}>
      {Array.from({ length: n }, (_, i) => {
        const gone = i >= n - lost;
        const x = 5 + i * 10;
        if (gone) return <circle key={i} cx={x} cy={6} r={3.4} fill="none" stroke="var(--loss)" strokeOpacity={0.75} strokeWidth={1} />;
        if (locked)
          return <circle key={i} cx={x} cy={6} r={3.4} fill="none" stroke="var(--ink)" strokeOpacity={0.35} strokeWidth={1} strokeDasharray="1.6 1.4" />;
        return <circle key={i} cx={x} cy={6} r={3.6} fill="var(--accent)" />;
      })}
    </svg>
  );
}
