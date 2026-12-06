// Generic layered tree renderer used by the AVL and Trie labs.
// x = in-order / leaf-order position, y = depth, so the drawing mirrors the structure exactly.
import { motion } from 'framer-motion';

export interface TreeNode {
  id: string;
  label: string;
  sub?: string;
  children: (TreeNode | null)[];
  tone?: 'signal' | 'warn' | 'crit' | 'ok' | 'muted';
}

interface Placed { node: TreeNode; x: number; depth: number; parent?: Placed }

function layout(root: TreeNode | null, binary: boolean) {
  const placed: Placed[] = [];
  let cursor = 0;
  const walk = (n: TreeNode, depth: number, parent?: Placed): Placed => {
    const p: Placed = { node: n, x: 0, depth, parent };
    if (binary) {
      const [l, r] = n.children;
      if (l) walk(l, depth + 1, p);
      p.x = cursor++;
      placed.push(p);
      if (r) walk(r, depth + 1, p);
    } else {
      const kids = n.children.filter(Boolean) as TreeNode[];
      if (kids.length === 0) { p.x = cursor++; placed.push(p); }
      else {
        const placedKids = kids.map((k) => walk(k, depth + 1, p));
        p.x = (placedKids[0].x + placedKids[placedKids.length - 1].x) / 2;
        placed.push(p);
      }
    }
    return p;
  };
  if (root) walk(root, 0);
  return { placed, width: Math.max(1, cursor) };
}

const TONE: Record<string, { fill: string; stroke: string }> = {
  signal: { fill: 'rgba(52,211,245,0.2)', stroke: '#34d3f5' },
  warn: { fill: 'rgba(242,181,68,0.15)', stroke: '#f2b544' },
  crit: { fill: 'rgba(255,91,97,0.18)', stroke: '#ff5b61' },
  ok: { fill: 'rgba(61,220,151,0.15)', stroke: '#3ddc97' },
  muted: { fill: '#0f151d', stroke: '#233142' },
};

export function TreeView({ root, binary = true, nodeR = 16, height = 340 }: { root: TreeNode | null; binary?: boolean; nodeR?: number; height?: number }) {
  const { placed, width } = layout(root, binary);
  const maxDepth = placed.reduce((m, p) => Math.max(m, p.depth), 0);
  const colW = Math.max(nodeR * 2.6, 34);
  const rowH = Math.max(46, nodeR * 3.2);
  const W = Math.max(width * colW + 40, 300);
  const H = (maxDepth + 1) * rowH + 30;
  const X = (p: Placed) => 20 + (p.x + 0.5) * colW;
  const Y = (p: Placed) => 24 + p.depth * rowH;
  if (!root) return <div className="text-fg-3 text-[13px] py-10 text-center">The tree is empty.</div>;
  return (
    <div className="overflow-x-auto">
      <svg viewBox={`0 0 ${W} ${H}`} style={{ width: Math.max(W, 300), maxWidth: '100%', minWidth: Math.min(W, 1100), maxHeight: height }} role="img" aria-label="Tree diagram">
        {placed.map((p) => p.parent && (
          <motion.line key={`e-${p.node.id}`} initial={false} animate={{ x1: X(p.parent), y1: Y(p.parent), x2: X(p), y2: Y(p) }} stroke="#2a3a4d" strokeWidth={1.3} />
        ))}
        {placed.map((p) => {
          const t = TONE[p.node.tone ?? 'muted'];
          return (
            <motion.g key={p.node.id} initial={false} animate={{ x: X(p), y: Y(p) }} transition={{ type: 'spring', stiffness: 220, damping: 24 }}>
              <circle r={nodeR} fill={t.fill} stroke={t.stroke} strokeWidth={1.4} />
              <text textAnchor="middle" y={4} fontSize={nodeR > 13 ? 11.5 : 10} fontWeight={600} fill="#e6edf5" fontFamily={binary ? undefined : 'JetBrains Mono Variable, monospace'}>{p.node.label}</text>
              {p.node.sub && <text textAnchor="middle" y={nodeR + 12} fontSize={9.5} fill="#6b7a8d">{p.node.sub}</text>}
            </motion.g>
          );
        })}
      </svg>
    </div>
  );
}
