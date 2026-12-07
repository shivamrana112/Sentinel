// Interactive network topology drawn in SVG.
//
// The canvas renders exactly what the engine returned: positions come from the
// engine's deterministic layout (dragged positions are written back with
// updateDevice), states come from device status, and every overlay (blast
// radius rings, traversal steps, highlighted paths) is passed in from engine
// results by the page that hosts the canvas.
import { memo, useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as RPointerEvent } from 'react';
import { Maximize2, Minus, Plus, Scissors } from 'lucide-react';
import type { Connection, Device, Topology } from '../types';
import { iconFor } from './DeviceIcon';
import { call } from '../api';
import { CANVAS, LIGHT, reachFill } from '../lib/palette';

export interface NodeOverlay {
  ring?: number;          // BFS hop layer (0 = source)
  probability?: number;   // likelihood of reaching (0..1)
  tone?: 'visited' | 'current' | 'frontier' | 'muted';
}

export interface CanvasProps {
  topology: Topology;
  selected?: string | null;
  onSelect?: (id: string | null) => void;
  overlay?: Record<string, NodeOverlay>;
  pathNodes?: string[] | null;           // ordered path to highlight
  treeEdges?: [string, string][];        // traversal tree edges to highlight
  dimUnmarked?: boolean;                 // fade nodes not in overlay
  filter?: (d: Device) => boolean;
  showEdgeLabels?: boolean;
  className?: string;
  interactive?: boolean;
  compact?: boolean;
}

const W = 1600;
const H = 980;

type View = { x: number; y: number; k: number };

// Diamond outline centred on the node, used for crown jewels.
const diamond = (h: number) => `M0,${-h} L${h},0 L0,${h} L${-h},0 Z`;

function edgeKey(a: string, b: string) {
  return `${a}>${b}`;
}

function NetworkCanvasImpl({
  topology, selected, onSelect, overlay, pathNodes, treeEdges, dimUnmarked, filter, showEdgeLabels,
  className, interactive = true, compact,
}: CanvasProps) {
  const svgRef = useRef<SVGSVGElement>(null);
  const [view, setView] = useState<View>({ x: 0, y: 0, k: 1 });
  const [pos, setPos] = useState<Record<string, { x: number; y: number }>>({});
  const [hover, setHover] = useState<string | null>(null);
  const drag = useRef<{ kind: 'pan' | 'node'; id?: string; sx: number; sy: number; ox: number; oy: number; moved: boolean } | null>(null);

  // Reset local positions whenever the engine sends a new layout.
  useEffect(() => {
    const p: Record<string, { x: number; y: number }> = {};
    for (const d of topology.devices) p[d.id] = { x: d.x, y: d.y };
    setPos(p);
  }, [topology]);

  const devices = useMemo(() => topology.devices.filter((d) => (filter ? filter(d) : true)), [topology, filter]);
  const visible = useMemo(() => new Set(devices.map((d) => d.id)), [devices]);
  const byId = useMemo(() => Object.fromEntries(topology.devices.map((d) => [d.id, d])), [topology]);

  const pathEdges = useMemo(() => {
    const s = new Set<string>();
    if (pathNodes) for (let i = 1; i < pathNodes.length; i++) s.add(edgeKey(pathNodes[i - 1], pathNodes[i]));
    return s;
  }, [pathNodes]);
  const tree = useMemo(() => new Set((treeEdges ?? []).map(([a, b]) => edgeKey(a, b))), [treeEdges]);
  const pairSet = useMemo(() => new Set(topology.connections.map((c) => edgeKey(c.from, c.to))), [topology]);

  // ------------------------------------------------------------ pan & zoom
  const toWorld = useCallback(
    (clientX: number, clientY: number) => {
      const svg = svgRef.current;
      if (!svg) return { x: 0, y: 0 };
      const r = svg.getBoundingClientRect();
      const scale = Math.min(r.width / W, r.height / H);
      const offX = (r.width - W * scale) / 2;
      const offY = (r.height - H * scale) / 2;
      const sx = (clientX - r.left - offX) / scale;
      const sy = (clientY - r.top - offY) / scale;
      return { x: (sx - view.x) / view.k, y: (sy - view.y) / view.k, sx, sy };
    },
    [view],
  );

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg || !interactive) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const r = svg.getBoundingClientRect();
      const scale = Math.min(r.width / W, r.height / H);
      const sx = (e.clientX - r.left - (r.width - W * scale) / 2) / scale;
      const sy = (e.clientY - r.top - (r.height - H * scale) / 2) / scale;
      setView((v) => {
        const k = Math.max(0.5, Math.min(3.5, v.k * (e.deltaY < 0 ? 1.12 : 1 / 1.12)));
        return { k, x: sx - ((sx - v.x) * k) / v.k, y: sy - ((sy - v.y) * k) / v.k };
      });
    };
    svg.addEventListener('wheel', onWheel, { passive: false });
    return () => svg.removeEventListener('wheel', onWheel);
  }, [interactive]);

  const zoomBy = (f: number) =>
    setView((v) => {
      const k = Math.max(0.5, Math.min(3.5, v.k * f));
      const cx = W / 2, cy = H / 2;
      return { k, x: cx - ((cx - v.x) * k) / v.k, y: cy - ((cy - v.y) * k) / v.k };
    });

  const onPointerDown = (e: RPointerEvent<SVGSVGElement>) => {
    if (!interactive) return;
    const target = (e.target as Element).closest('[data-node]') as SVGGElement | null;
    const w = toWorld(e.clientX, e.clientY);
    if (target) {
      const id = target.dataset.node!;
      drag.current = { kind: 'node', id, sx: w.x, sy: w.y, ox: pos[id]?.x ?? 0, oy: pos[id]?.y ?? 0, moved: false };
    } else {
      drag.current = { kind: 'pan', sx: e.clientX, sy: e.clientY, ox: view.x, oy: view.y, moved: false };
    }
    (e.currentTarget as Element).setPointerCapture(e.pointerId);
  };
  const onPointerMove = (e: RPointerEvent<SVGSVGElement>) => {
    const d = drag.current;
    if (!d) return;
    if (d.kind === 'node' && d.id) {
      const w = toWorld(e.clientX, e.clientY);
      const dx = w.x - d.sx, dy = w.y - d.sy;
      if (Math.abs(dx) + Math.abs(dy) > 2) d.moved = true;
      setPos((p) => ({ ...p, [d.id!]: { x: d.ox + dx, y: d.oy + dy } }));
    } else {
      const svg = svgRef.current!;
      const r = svg.getBoundingClientRect();
      const scale = Math.min(r.width / W, r.height / H);
      const dx = (e.clientX - d.sx) / scale, dy = (e.clientY - d.sy) / scale;
      if (Math.abs(dx) + Math.abs(dy) > 3) d.moved = true;
      setView((v) => ({ ...v, x: d.ox + dx, y: d.oy + dy }));
    }
  };
  const onPointerUp = () => {
    const d = drag.current;
    drag.current = null;
    if (!d) return;
    if (d.kind === 'node' && d.id) {
      if (d.moved) {
        const p = pos[d.id];
        if (p) call('updateDevice', { id: d.id, x: Math.round(p.x), y: Math.round(p.y) }).catch(() => {});
      } else onSelect?.(d.id === selected ? null : d.id);
    } else if (!d.moved) onSelect?.(null);
  };

  const onKey = (e: React.KeyboardEvent, id: string) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onSelect?.(id === selected ? null : id);
    }
  };

  const focusNeighbours = useMemo(() => {
    const focus = hover ?? selected;
    if (!focus) return null;
    const s = new Set<string>([focus]);
    for (const c of topology.connections) {
      if (c.from === focus) s.add(c.to);
      if (c.to === focus) s.add(c.from);
    }
    return s;
  }, [hover, selected, topology]);

  const labelEdges = showEdgeLabels || view.k > 1.6;

  const renderEdge = (c: Connection) => {
    if (!visible.has(c.from) || !visible.has(c.to)) return null;
    const a = pos[c.from], b = pos[c.to];
    if (!a || !b) return null;
    const key = edgeKey(c.from, c.to);
    const onPath = pathEdges.has(key);
    const inTree = tree.has(key);
    const focus = hover ?? selected;
    const touchesFocus = focus && (c.from === focus || c.to === focus);
    const reverse = pairSet.has(edgeKey(c.to, c.from));
    // Offset bidirectional pairs so both arrows are visible.
    const dx = b.x - a.x, dy = b.y - a.y;
    const len = Math.hypot(dx, dy) || 1;
    const nx = -dy / len, ny = dx / len;
    const off = reverse ? 5 : 0;
    const r = 15;
    const x1 = a.x + (dx / len) * r + nx * off, y1 = a.y + (dy / len) * r + ny * off;
    const x2 = b.x - (dx / len) * (r + 4) + nx * off, y2 = b.y - (dy / len) * (r + 4) + ny * off;
    const ov = overlay;
    const reached = ov && ov[c.from] && ov[c.to] && ov[c.from].tone !== 'muted' && ov[c.to].tone !== 'muted';
    // Attack path: red, thick, arrowed, flowing. Reached and traversal edges:
    // muted teal. Disabled (interdicted) edges: dashed with a scissors mark.
    let stroke: string = CANVAS.edge;
    let width = 1;
    let opacity = 1;
    let marker = 'url(#arrow)';
    if (dimUnmarked && !reached) opacity = 0.4;
    if (reached && dimUnmarked) { stroke = CANVAS.path; opacity = 0.6; width = 1.3; marker = 'url(#arrow-path)'; }
    if (touchesFocus) { stroke = CANVAS.edgeFocus; opacity = 1; }
    if (inTree) { stroke = CANVAS.pathBright; opacity = 0.95; width = 1.8; marker = 'url(#arrow-path)'; }
    if (onPath) { stroke = CANVAS.attack; opacity = 1; width = 3; marker = 'url(#arrow-attack)'; }
    if (!c.enabled) { stroke = CANVAS.disabled; opacity = dimUnmarked ? 0.45 : 0.9; width = 1.2; marker = 'url(#arrow)'; }
    const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
    return (
      <g key={c.id}>
        <line
          x1={x1} y1={y1} x2={x2} y2={y2}
          stroke={stroke} strokeWidth={width} strokeOpacity={opacity}
          strokeDasharray={!c.enabled ? '4 4' : undefined}
          strokeLinecap="round"
          className={onPath ? 'path-flow' : undefined}
          markerEnd={marker}
        />
        {!c.enabled && (
          <g transform={`translate(${mx},${my})`} pointerEvents="none" opacity={dimUnmarked ? 0.6 : 1}>
            <circle r={8} fill={CANVAS.bg} stroke={CANVAS.disabled} strokeWidth={1} />
            <Scissors x={-5} y={-5} width={10} height={10} color={CANVAS.muted} strokeWidth={2} />
          </g>
        )}
        {(onPath || (labelEdges && touchesFocus)) && c.enabled && (
          <g transform={`translate(${mx},${my})`} pointerEvents="none">
            <rect x={-21} y={-8.5} width={42} height={17} rx={8.5} fill={CANVAS.chip} stroke={onPath ? CANVAS.attack : CANVAS.segmentLine} strokeOpacity={0.9} />
            <text textAnchor="middle" y={3.5} fontSize={9.5} fill={onPath ? CANVAS.text : CANVAS.muted} fontFamily="JetBrains Mono Variable, monospace">
              {c.protocol}
            </text>
          </g>
        )}
      </g>
    );
  };

  const pathSet = useMemo(() => new Set(pathNodes ?? []), [pathNodes]);

  const renderNode = (d: Device) => {
    const p = pos[d.id];
    if (!p) return null;
    const ov = overlay?.[d.id];
    const isSel = selected === d.id;
    const crown = d.criticality >= 5;
    const compromised = d.status === 'compromised';
    const isolated = d.status === 'isolated';
    const onPath = pathSet.has(d.id);
    let fill: string = CANVAS.node;
    let stroke: string = CANVAS.nodeRing;
    let iconColor: string = CANVAS.text;
    let opacity = 1;
    if (dimUnmarked && !ov) opacity = 0.32;
    if (ov?.tone === 'muted') opacity = 0.32;
    if (ov && ov.tone !== 'muted') {
      stroke = CANVAS.pathBright;
      fill = reachFill(ov.probability ?? 0.5);
      iconColor = CANVAS.text;
    }
    if (ov?.tone === 'current') { fill = CANVAS.pathBright; stroke = CANVAS.nodeRingStrong; iconColor = CANVAS.bg; }
    if (ov?.tone === 'frontier') { stroke = CANVAS.info; fill = CANVAS.frontierFill; }
    if (onPath) { stroke = CANVAS.attack; iconColor = CANVAS.text; opacity = 1; }
    if (crown && !compromised && !isolated) { stroke = CANVAS.jewel; }
    if (compromised) { fill = CANVAS.attack; stroke = CANVAS.nodeRingStrong; iconColor = CANVAS.white; opacity = 1; }
    if (isolated) { fill = CANVAS.isolated; stroke = CANVAS.disabled; iconColor = CANVAS.muted; }
    const focusDim = focusNeighbours && !focusNeighbours.has(d.id) ? 0.45 : 1;
    const Icon = iconFor(d.type);
    const r = crown ? 15 : d.type === 'workstation' ? 11 : 13;
    const showLabel = !compact && (view.k > 0.9 || d.type !== 'workstation' || isSel || onPath || hover === d.id);
    return (
      <g
        key={d.id}
        data-node={d.id}
        transform={`translate(${p.x},${p.y})`}
        opacity={opacity * focusDim}
        className="cursor-pointer outline-none"
        tabIndex={interactive ? 0 : -1}
        role="button"
        aria-label={`${d.id} ${d.name}, ${d.status}${crown ? ', crown jewel' : ''}`}
        onKeyDown={(e) => onKey(e, d.id)}
        onPointerEnter={() => setHover(d.id)}
        onPointerLeave={() => setHover((h) => (h === d.id ? null : h))}
      >
        {compromised && <circle r={r} fill="none" stroke={CANVAS.attack} strokeWidth={2} className="pulse-ring" />}
        {compromised && <circle r={r + 4.5} fill="none" stroke={CANVAS.attack} strokeWidth={1.6} />}
        {ov?.tone === 'current' && <circle r={r} fill="none" stroke={CANVAS.pathBright} strokeWidth={2} className="pulse-ring" />}
        {crown && (
          <>
            <path d={diamond(r + 10)} fill={CANVAS.jewel} opacity={0.5} filter="url(#jewel-glow)" className="jewel-glow" />
            <path d={diamond(r + 7)} fill="none" stroke={CANVAS.jewel} strokeWidth={1.6} />
          </>
        )}
        {isSel && <circle r={r + (crown ? 12 : 6)} fill="none" stroke={CANVAS.nodeRingStrong} strokeWidth={1.5} strokeDasharray={crown ? '3 3' : undefined} />}
        <circle r={r} fill={fill} stroke={stroke} strokeWidth={crown || compromised ? 1.6 : 1.1} strokeDasharray={isolated ? '3 2' : undefined} />
        <Icon x={-7} y={-7} width={14} height={14} color={iconColor} strokeWidth={1.8} />
        {d.maxCvss >= 7 && !compromised && (
          <circle cx={r * 0.72} cy={-r * 0.72} r={3.6} fill={d.maxCvss >= 9 ? CANVAS.attack : CANVAS.jewel} stroke={CANVAS.bg} strokeWidth={1.4} />
        )}
        {showLabel && (
          <text
            y={r + (crown ? 19 : 14)}
            textAnchor="middle"
            fontSize={d.type === 'workstation' ? 9.5 : 10.5}
            fontWeight={crown || isSel ? 600 : 450}
            fill={isSel || onPath || crown ? CANVAS.text : CANVAS.muted}
            fontFamily="JetBrains Mono Variable, monospace"
            paintOrder="stroke"
            stroke={CANVAS.bg}
            strokeWidth={3.5}
            pointerEvents="none"
          >
            {d.id}
          </text>
        )}
      </g>
    );
  };

  const hovered = hover ? byId[hover] : null;

  return (
    <div className={`relative canvas-grid overflow-hidden ${className ?? ''}`}>
      <svg
        ref={svgRef}
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="xMidYMid meet"
        className="w-full h-full select-none touch-none"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        role="img"
        aria-label="Network topology graph"
      >
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
            <path d="M0,0 L10,5 L0,10 z" fill={CANVAS.edgeArrow} />
          </marker>
          <marker id="arrow-path" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
            <path d="M0,0 L10,5 L0,10 z" fill={CANVAS.path} />
          </marker>
          <marker id="arrow-attack" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="4.5" markerHeight="4.5" orient="auto-start-reverse">
            <path d="M0,0 L10,5 L0,10 z" fill={CANVAS.attack} />
          </marker>
          <filter id="jewel-glow" x="-100%" y="-100%" width="300%" height="300%">
            <feGaussianBlur stdDeviation="6" />
          </filter>
        </defs>
        <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
          {topology.segments.map((s) => (
            <g key={s.key}>
              <rect x={s.x} y={s.y} width={s.w} height={s.h} rx={18} fill={CANVAS.segmentFill} stroke={CANVAS.segmentLine} strokeWidth={1} />
              <text x={s.x + 16} y={s.y + 24} fontSize={13} fontWeight={500} fill={CANVAS.muted} fontFamily="Newsreader Variable, Georgia, serif" letterSpacing="0.01em">
                {s.name}
              </text>
            </g>
          ))}
          <g>{topology.connections.map(renderEdge)}</g>
          <g>{devices.map(renderNode)}</g>
        </g>
      </svg>
      {interactive && (
        <div className="absolute right-3 top-3 flex flex-col rounded-[9px] overflow-hidden border border-white/12 bg-canvas/90 backdrop-blur-sm no-print divide-y divide-white/10">
          <button aria-label="Zoom in" title="Zoom in" onClick={() => zoomBy(1.25)} className="size-8 grid place-items-center text-canvas-muted hover:text-canvas-text hover:bg-white/8"><Plus className="size-4" /></button>
          <button aria-label="Zoom out" title="Zoom out" onClick={() => zoomBy(0.8)} className="size-8 grid place-items-center text-canvas-muted hover:text-canvas-text hover:bg-white/8"><Minus className="size-4" /></button>
          <button aria-label="Reset view" title="Reset view" onClick={() => setView({ x: 0, y: 0, k: 1 })} className="size-8 grid place-items-center text-canvas-muted hover:text-canvas-text hover:bg-white/8"><Maximize2 className="size-3.5" /></button>
        </div>
      )}
      {hovered && interactive && (
        <div className="absolute right-14 top-3 pointer-events-none rounded-[10px] bg-raised border border-hairline shadow-[var(--shadow-pop)] px-3 py-2.5 text-xs max-w-[280px] text-fg">
          <div className="font-semibold text-headline text-[13px]">{hovered.name}</div>
          <div className="mono text-fg-3">{hovered.id} {hovered.ip}</div>
          <div className="mt-1 text-fg-2">
            Criticality {hovered.criticality}/5, risk <span className="mono">{hovered.risk.toFixed(1)}</span>
            {hovered.maxCvss > 0 && <>, max CVSS <span className="mono">{hovered.maxCvss.toFixed(1)}</span></>}
          </div>
          {overlay?.[hovered.id]?.probability !== undefined && (
            <div className="text-ok">Reach likelihood <span className="mono">{(overlay[hovered.id].probability! * 100).toFixed(1)}%</span></div>
          )}
        </div>
      )}
    </div>
  );
}

export const NetworkCanvas = memo(NetworkCanvasImpl);

// Legend for the canvas. `onDark` renders it as a chip inside the canvas
// panel; otherwise it sits on a light surface below the graph.
export function CanvasLegend({ onDark }: { onDark?: boolean }) {
  const line = (color: string, dashed?: boolean, w = 2) => (
    <svg width="22" height="10" aria-hidden className="shrink-0">
      <line x1="1" y1="5" x2="17" y2="5" stroke={color} strokeWidth={w} strokeDasharray={dashed ? '3 3' : undefined} strokeLinecap="round" />
      <path d="M16,1.5 L21,5 L16,8.5 z" fill={color} />
    </svg>
  );
  const node = (fill: string, stroke: string, ring?: boolean) => (
    <svg width="14" height="14" aria-hidden className="shrink-0">
      <circle cx="7" cy="7" r={ring ? 4.2 : 5.5} fill={fill} stroke={stroke} strokeWidth={1.2} />
      {ring && <circle cx="7" cy="7" r="6.3" fill="none" stroke={fill} strokeWidth={1} />}
    </svg>
  );
  const jewel = (
    <svg width="14" height="14" aria-hidden className="shrink-0"><path d="M7 0.8 L13.2 7 L7 13.2 L0.8 7 Z" fill="none" stroke={CANVAS.jewel} strokeWidth={1.5} /></svg>
  );
  const dot = (c: string) => <svg width="8" height="8" aria-hidden className="shrink-0"><circle cx="4" cy="4" r="3.4" fill={c} /></svg>;
  const cut = (
    <span className="flex items-center gap-0.5">{line(onDark ? CANVAS.disabled : LIGHT.subtle, true, 1.4)}<Scissors className="size-3" aria-hidden /></span>
  );
  const item = (el: React.ReactNode, label: string) => (
    <li className="flex items-center gap-1.5">{el}<span>{label}</span></li>
  );
  return (
    <ul aria-label="Map legend" className={`flex flex-wrap gap-x-4 gap-y-1.5 text-[11.5px] ${onDark ? 'text-canvas-muted' : 'text-fg-3'}`}>
      {item(node(CANVAS.attack, CANVAS.nodeRingStrong, true), 'Simulated compromise')}
      {item(node(reachFill(0.6), CANVAS.pathBright), 'Potentially reachable')}
      {item(jewel, 'Crown jewel')}
      {item(line(CANVAS.attack, false, 2.6), 'Attack path')}
      {item(line(CANVAS.path), 'Reachable route')}
      {item(cut, 'Disabled connection')}
      {item(dot(CANVAS.attack), 'CVSS 9+ open')}
      {item(dot(CANVAS.jewel), 'CVSS 7+ open')}
    </ul>
  );
}
