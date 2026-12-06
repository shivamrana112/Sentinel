// Interactive network topology drawn in SVG.
//
// The canvas renders exactly what the engine returned: positions come from the
// engine's deterministic layout (dragged positions are written back with
// updateDevice), states come from device status, and every overlay (blast
// radius rings, traversal steps, highlighted paths) is passed in from engine
// results by the page that hosts the canvas.
import { memo, useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as RPointerEvent } from 'react';
import { Maximize2, Minus, Plus } from 'lucide-react';
import type { Connection, Device, Topology } from '../types';
import { iconFor } from './DeviceIcon';
import { call } from '../api';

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
    let stroke = '#2a3a4d';
    let width = 1;
    let opacity = 0.55;
    let marker = 'url(#arrow)';
    if (dimUnmarked && !reached) opacity = 0.12;
    if (reached && dimUnmarked) { stroke = '#2f6f82'; opacity = 0.55; }
    if (touchesFocus) { stroke = '#7f93ab'; opacity = 0.95; }
    if (inTree) { stroke = '#34d3f5'; opacity = 0.85; width = 1.6; marker = 'url(#arrow-signal)'; }
    if (onPath) { stroke = '#34d3f5'; opacity = 1; width = 2.6; marker = 'url(#arrow-signal)'; }
    if (!c.enabled) { stroke = '#4a5566'; opacity = dimUnmarked ? 0.1 : 0.35; marker = 'url(#arrow)'; }
    const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
    return (
      <g key={c.id}>
        <line
          x1={x1} y1={y1} x2={x2} y2={y2}
          stroke={stroke} strokeWidth={width} strokeOpacity={opacity}
          strokeDasharray={!c.enabled ? '3 4' : undefined}
          className={onPath ? 'path-flow' : undefined}
          markerEnd={marker}
        />
        {(onPath || (labelEdges && touchesFocus)) && c.enabled && (
          <g transform={`translate(${mx},${my})`} pointerEvents="none">
            <rect x={-20} y={-8} width={40} height={16} rx={4} fill="#0a0f15" stroke={onPath ? '#34d3f5' : '#233142'} strokeOpacity={0.8} />
            <text textAnchor="middle" y={4} fontSize={9.5} fill={onPath ? '#34d3f5' : '#a7b4c4'} fontFamily="JetBrains Mono Variable, monospace">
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
    let fill = '#151d27';
    let stroke = '#324559';
    let iconColor = '#a7b4c4';
    let opacity = 1;
    if (dimUnmarked && !ov) opacity = 0.28;
    if (ov?.tone === 'muted') opacity = 0.28;
    if (ov && ov.tone !== 'muted') {
      stroke = '#34d3f5';
      fill = `rgba(52,211,245,${0.08 + 0.32 * (ov.probability ?? 0.5)})`;
      iconColor = '#e6edf5';
    }
    if (ov?.tone === 'current') { fill = '#34d3f5'; iconColor = '#05080c'; }
    if (ov?.tone === 'frontier') { stroke = '#6c95ff'; fill = 'rgba(108,149,255,0.18)'; }
    if (onPath) { stroke = '#34d3f5'; iconColor = '#e6edf5'; opacity = 1; }
    if (compromised) { fill = '#ff5b61'; stroke = '#ff5b61'; iconColor = '#05080c'; opacity = 1; }
    if (isolated) { fill = '#0f151d'; stroke = '#6b7a8d'; iconColor = '#6b7a8d'; }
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
        {compromised && <circle r={r} fill="none" stroke="#ff5b61" strokeWidth={2} className="pulse-ring" />}
        {ov?.tone === 'current' && <circle r={r} fill="none" stroke="#34d3f5" strokeWidth={2} className="pulse-ring" />}
        {crown && <circle r={r + 5} fill="none" stroke="#f2b544" strokeWidth={1.4} strokeDasharray="2 3" opacity={0.9} />}
        {isSel && <circle r={r + (crown ? 9 : 6)} fill="none" stroke="#e6edf5" strokeWidth={1.5} />}
        <circle r={r} fill={fill} stroke={stroke} strokeWidth={1.4} strokeDasharray={isolated ? '3 2' : undefined} />
        <Icon x={-7} y={-7} width={14} height={14} color={iconColor} strokeWidth={1.9} />
        {d.maxCvss >= 7 && !compromised && (
          <circle cx={r * 0.72} cy={-r * 0.72} r={3.6} fill={d.maxCvss >= 9 ? '#ff5b61' : '#f2b544'} stroke="#05080c" strokeWidth={1.2} />
        )}
        {showLabel && (
          <text
            y={r + 13}
            textAnchor="middle"
            fontSize={d.type === 'workstation' ? 9.5 : 10.5}
            fontWeight={crown || isSel ? 600 : 450}
            fill={isSel || onPath ? '#e6edf5' : '#a7b4c4'}
            paintOrder="stroke"
            stroke="#05080c"
            strokeWidth={3}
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
            <path d="M0,0 L10,5 L0,10 z" fill="#4b5e75" />
          </marker>
          <marker id="arrow-signal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
            <path d="M0,0 L10,5 L0,10 z" fill="#34d3f5" />
          </marker>
        </defs>
        <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
          {topology.segments.map((s) => (
            <g key={s.key}>
              <rect x={s.x} y={s.y} width={s.w} height={s.h} rx={14} fill={`rgba(108,149,255,${0.012 + s.trust * 0.008})`} stroke="#1c2836" strokeWidth={1} />
              <text x={s.x + 14} y={s.y + 21} fontSize={12} fontWeight={600} fill="#6b7a8d" style={{ fontStretch: '115%' }}>
                {s.name}
              </text>
            </g>
          ))}
          <g>{topology.connections.map(renderEdge)}</g>
          <g>{devices.map(renderNode)}</g>
        </g>
      </svg>
      {interactive && (
        <div className="absolute right-3 bottom-3 flex flex-col gap-1 no-print">
          <button aria-label="Zoom in" onClick={() => zoomBy(1.25)} className="size-8 grid place-items-center rounded-md bg-ink-2/90 border border-line text-fg-2 hover:text-fg"><Plus className="size-4" /></button>
          <button aria-label="Zoom out" onClick={() => zoomBy(0.8)} className="size-8 grid place-items-center rounded-md bg-ink-2/90 border border-line text-fg-2 hover:text-fg"><Minus className="size-4" /></button>
          <button aria-label="Reset view" onClick={() => setView({ x: 0, y: 0, k: 1 })} className="size-8 grid place-items-center rounded-md bg-ink-2/90 border border-line text-fg-2 hover:text-fg"><Maximize2 className="size-3.5" /></button>
        </div>
      )}
      {hovered && interactive && (
        <div className="absolute left-3 bottom-3 pointer-events-none rounded-md bg-ink-2/95 border border-line px-3 py-2 text-xs max-w-[280px]">
          <div className="font-semibold text-fg text-[13px]">{hovered.name}</div>
          <div className="mono text-fg-3">{hovered.id} {hovered.ip}</div>
          <div className="mt-1 text-fg-2">
            Criticality {hovered.criticality}/5, risk {hovered.risk.toFixed(1)}
            {hovered.maxCvss > 0 && <>, max CVSS {hovered.maxCvss.toFixed(1)}</>}
          </div>
          {overlay?.[hovered.id]?.probability !== undefined && (
            <div className="text-signal">Reach likelihood {(overlay[hovered.id].probability! * 100).toFixed(1)}%</div>
          )}
        </div>
      )}
    </div>
  );
}

export const NetworkCanvas = memo(NetworkCanvasImpl);

export function CanvasLegend() {
  const item = (el: React.ReactNode, label: string) => (
    <div className="flex items-center gap-1.5">{el}<span>{label}</span></div>
  );
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1.5 text-[11.5px] text-fg-3">
      {item(<span className="size-3 rounded-full bg-crit" />, 'Simulated compromise')}
      {item(<span className="size-3 rounded-full border border-signal bg-signal/25" />, 'Potentially reachable')}
      {item(<span className="size-3 rounded-full border border-dashed border-warn" />, 'Crown jewel')}
      {item(<span className="size-2 rounded-full bg-crit" />, 'CVSS 9+ open')}
      {item(<span className="size-2 rounded-full bg-warn" />, 'CVSS 7+ open')}
      {item(<span className="w-4 border-t border-dashed border-fg-3" />, 'Disabled connection')}
    </div>
  );
}
