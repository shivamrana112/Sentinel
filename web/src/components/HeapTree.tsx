// Draws a binary heap both as the array it really is and as the implicit tree
// (parent(i) = (i-1)/2). Positions that moved in the last operation glow.
import { motion } from 'framer-motion';
import { CANVAS } from '../lib/palette';

export interface HeapItem { label: string; key: number }

export function HeapTree({ items, moved = [], highlight, height = 260 }: { items: HeapItem[]; moved?: number[]; highlight?: number; height?: number }) {
  const n = items.length;
  const levels = Math.max(1, Math.ceil(Math.log2(n + 1)));
  const W = 1000;
  const levelH = Math.min(62, (height - 40) / Math.max(1, levels - 1 || 1));
  const pos = (i: number) => {
    const level = Math.floor(Math.log2(i + 1));
    const first = 2 ** level - 1;
    const slots = 2 ** level;
    const x = ((i - first + 0.5) / slots) * W;
    return { x, y: 24 + level * levelH };
  };
  const movedSet = new Set(moved);
  const r = levels > 5 ? 13 : 17;
  return (
    <div className="space-y-3">
      <div className="canvas-panel p-3">
      <svg viewBox={`0 0 ${W} ${24 + (levels - 1) * levelH + 30}`} className="w-full" style={{ maxHeight: height }} role="img" aria-label="Heap as a binary tree">
        {items.map((_, i) => {
          if (i === 0) return null;
          const a = pos(Math.floor((i - 1) / 2)), b = pos(i);
          return <line key={`e${i}`} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={CANVAS.edge} strokeWidth={1.2} />;
        })}
        {items.map((it, i) => {
          const p = pos(i);
          const hot = movedSet.has(i) || i === highlight;
          return (
            <motion.g key={`${it.label}-${i}`} initial={false} animate={{ x: p.x, y: p.y }} transition={{ type: 'spring', stiffness: 260, damping: 26 }}>
              <circle r={r} fill={i === 0 ? CANVAS.rootFill : CANVAS.node} stroke={hot ? CANVAS.jewel : i === 0 ? CANVAS.pathBright : CANVAS.nodeRing} strokeWidth={hot ? 2.2 : 1.1} />
              <text textAnchor="middle" y={4} fontSize={levels > 5 ? 9.5 : 11} fill={CANVAS.text} fontWeight={600} fontFamily="JetBrains Mono Variable, monospace">{Number.isInteger(it.key) ? it.key : it.key.toFixed(1)}</text>
              {levels <= 5 && (
                <text textAnchor="middle" y={r + 12} fontSize={9.5} fill={CANVAS.muted} fontFamily="JetBrains Mono Variable, monospace">{it.label}</text>
              )}
            </motion.g>
          );
        })}
      </svg>
      </div>
      <div className="flex flex-wrap gap-1" aria-label="Heap array">
        {items.map((it, i) => (
          <div key={`a${i}`} className={`min-w-[44px] rounded-md border px-1.5 py-1 text-center ${movedSet.has(i) || i === highlight ? 'border-amber bg-amber/10' : 'border-hairline bg-raised'}`}>
            <div className="text-[10px] text-fg-3">[{i}]</div>
            <div className="mono text-[12px] text-fg">{Number.isInteger(it.key) ? it.key : it.key.toFixed(1)}</div>
            <div className="mono text-[9.5px] text-fg-3 truncate max-w-[72px]">{it.label}</div>
          </div>
        ))}
        {items.length === 0 && <div className="text-fg-3 text-[13px]">The heap is empty.</div>}
      </div>
    </div>
  );
}
