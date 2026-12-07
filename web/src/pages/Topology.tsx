import { useEffect, useMemo, useRef, useState } from 'react';
import { Pause, Play, Plus, SkipBack, SkipForward, Link2, X } from 'lucide-react';
import { useSentinel } from '../store';
import { call } from '../api';
import { NetworkCanvas, CanvasLegend, type NodeOverlay } from '../components/NetworkCanvas';
import { DeviceDrawer } from '../components/DeviceDrawer';
import { Button, Field, Segmented, Select, inputCls, Tag } from '../components/ui';
import { useEngine } from '../lib/useEngine';
import type { Blast, Device } from '../types';
import { SEGMENT_SHORT, TYPE_LABEL, num, pct } from '../lib/format';

interface TraverseStep { id: string; from: string | null; depth?: number; cost?: number; probability?: number }
interface Traverse {
  algorithm: string; source: string; steps: TraverseStep[]; edgesExamined?: number; relaxations?: number;
  decreaseKeys?: number; structure: string; complexity: string; backEdges?: [string, string][];
}

type Algo = 'bfs' | 'dfs' | 'dijkstra';

export function TopologyPage() {
  const { topology, selected, select, highlightPath, setHighlightPath, run } = useSentinel();
  const [segment, setSegment] = useState('all');
  const [type, setType] = useState('all');
  const [view, setView] = useState<'blast' | 'plain'>('blast');
  const [labels, setLabels] = useState(false);
  const [algo, setAlgo] = useState<Algo>('bfs');
  const [trace, setTrace] = useState<Traverse | null>(null);
  const [step, setStep] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(380);
  const [dialog, setDialog] = useState<'device' | 'link' | null>(null);
  const blast = useEngine<Blast>('blastRadius');
  const timer = useRef<number | null>(null);

  // Animation clock
  useEffect(() => {
    if (!playing || !trace) return;
    timer.current = window.setInterval(() => {
      setStep((s) => {
        if (s >= trace.steps.length - 1) { setPlaying(false); return s; }
        return s + 1;
      });
    }, speed);
    return () => { if (timer.current) clearInterval(timer.current); };
  }, [playing, trace, speed]);

  const startTraversal = async (a: Algo = algo) => {
    const source = selected ?? topology?.devices.find((d) => d.status === 'compromised')?.id;
    if (!source) return;
    try {
      const t = await call<Traverse>('traverse', { algo: a, source });
      setTrace(t);
      setStep(0);
      setPlaying(true);
      setHighlightPath(null);
    } catch (e) {
      alert((e as Error).message);
    }
  };

  const overlay = useMemo(() => {
    const o: Record<string, NodeOverlay> = {};
    if (trace) {
      trace.steps.slice(0, step + 1).forEach((s, i) => {
        o[s.id] = { tone: i === step ? 'current' : 'visited', probability: s.probability ?? 0.6 };
      });
      return o;
    }
    if (view === 'blast' && blast.data?.active) {
      blast.data.layers.forEach((layer, h) => layer.forEach((d) => { o[d.id] = { ring: h, probability: d.probability }; }));
    }
    return o;
  }, [trace, step, view, blast.data]);

  const treeEdges = useMemo<[string, string][]>(() => {
    if (!trace) return [];
    return trace.steps.slice(1, step + 1).filter((s) => s.from).map((s) => [s.from!, s.id]);
  }, [trace, step]);

  const filter = useMemo(() => {
    if (segment === 'all' && type === 'all') return undefined;
    return (d: Device) => (segment === 'all' || d.segment === segment) && (type === 'all' || d.type === type);
  }, [segment, type]);

  if (!topology) return null;
  const types = Array.from(new Set(topology.devices.map((d) => d.type))).sort();
  const source = selected ?? topology.devices.find((d) => d.status === 'compromised')?.id;
  const current = trace?.steps[step];
  const dimming = !!trace || (view === 'blast' && !!blast.data?.active);

  return (
    <div className="h-[calc(100vh-100px)] flex min-h-[560px]">
      <div className="flex-1 min-w-0 flex flex-col">
        <div className="px-5 lg:px-8 pt-5 pb-3 flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h1 className="display text-[28px] leading-none">Network topology</h1>
          <p className="text-[13.5px] text-fg-3">
            {topology.devices.length} devices, {topology.connections.length} directed connections across {topology.segments.length} segments
          </p>
        </div>
        {/* Toolbar */}
        <div className="flex flex-wrap items-center gap-2 px-5 lg:px-8 pb-3">
          <Select value={segment} onChange={setSegment} className="w-[150px] h-8">
            <option value="all">All segments</option>
            {topology.segments.map((s) => <option key={s.key} value={s.key}>{s.name}</option>)}
          </Select>
          <Select value={type} onChange={setType} className="w-[160px] h-8">
            <option value="all">All device types</option>
            {types.map((t) => <option key={t} value={t}>{TYPE_LABEL[t] ?? t}</option>)}
          </Select>
          <Segmented size="sm" value={view} onChange={(v) => { setView(v); setTrace(null); }}
            options={[{ value: 'blast', label: 'Blast radius' }, { value: 'plain', label: 'Plain' }]} />
          <label className="flex items-center gap-1.5 text-xs text-fg-2 ml-1">
            <input type="checkbox" checked={labels} onChange={(e) => setLabels(e.target.checked)} />
            Protocol labels
          </label>
          <div className="flex-1" />
          <Button size="sm" onClick={() => setDialog('device')}><Plus className="size-3.5" />Device</Button>
          <Button size="sm" onClick={() => setDialog('link')}><Link2 className="size-3.5" />Connection</Button>
        </div>

        {/* Traversal bar */}
        <div className="flex flex-wrap items-center gap-3 mx-5 lg:mx-8 px-3 py-2 rounded-[10px] border hairline bg-surface text-[12.5px]">
          <span className="text-fg-2">Animate</span>
          <Segmented size="sm" value={algo} onChange={(a) => { setAlgo(a); if (trace) startTraversal(a); }}
            options={[{ value: 'bfs', label: 'BFS' }, { value: 'dfs', label: 'DFS' }, { value: 'dijkstra', label: 'Dijkstra' }]} />
          <span className="text-fg-3">from</span>
          <span className="mono text-fg">{source ?? 'select a device'}</span>
          <Button size="sm" tone="primary" disabled={!source} onClick={() => (trace && !playing && step < trace.steps.length - 1 ? setPlaying(true) : startTraversal())}>
            {playing ? <Pause className="size-3.5" /> : <Play className="size-3.5" />}{trace ? (playing ? 'Running' : 'Play') : 'Run'}
          </Button>
          {trace && (
            <>
              <button aria-label="Pause" onClick={() => setPlaying(false)} className="text-fg-3 hover:text-fg"><Pause className="size-4" /></button>
              <button aria-label="Step back" onClick={() => { setPlaying(false); setStep((s) => Math.max(0, s - 1)); }} className="text-fg-3 hover:text-fg"><SkipBack className="size-4" /></button>
              <input type="range" min={0} max={trace.steps.length - 1} value={step} onChange={(e) => { setPlaying(false); setStep(+e.target.value); }} className="w-40" aria-label="Traversal step" />
              <button aria-label="Step forward" onClick={() => { setPlaying(false); setStep((s) => Math.min(trace.steps.length - 1, s + 1)); }} className="text-fg-3 hover:text-fg"><SkipForward className="size-4" /></button>
              <span className="text-fg-2">Step {step + 1} of {trace.steps.length}</span>
              <Select value={String(speed)} onChange={(v) => setSpeed(+v)} className="h-7 w-[92px] text-xs">
                <option value="700">Slow</option>
                <option value="380">Normal</option>
                <option value="140">Fast</option>
              </Select>
              <button onClick={() => { setTrace(null); setPlaying(false); }} className="text-fg-3 hover:text-fg flex items-center gap-1"><X className="size-3.5" />Clear</button>
            </>
          )}
        </div>

        <div className="relative flex-1 min-h-0 mx-5 lg:mx-8 mt-3 mb-5 rounded-[14px] overflow-hidden">
          <NetworkCanvas
            topology={topology}
            selected={selected}
            onSelect={select}
            overlay={overlay}
            dimUnmarked={dimming}
            pathNodes={trace ? null : highlightPath}
            treeEdges={treeEdges}
            filter={filter}
            showEdgeLabels={labels}
            className="absolute inset-0"
          />
          {trace && current && (
            <div className="absolute top-3 left-3 rounded-[12px] bg-raised/95 border border-hairline shadow-[var(--shadow-pop)] p-3.5 w-[300px] text-[12.5px] text-fg space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-headline">{trace.algorithm.toUpperCase()} from {trace.source}</span>
                <Tag tone="signal">{trace.complexity}</Tag>
              </div>
              <div className="text-fg-2">Frontier held in a {trace.structure}.</div>
              <div className="text-fg">
                Visiting <span className="mono">{current.id}</span>
                {current.from && <> from <span className="mono">{current.from}</span></>}
              </div>
              <div className="text-fg-3">
                {trace.algorithm === 'dijkstra'
                  ? `Settled at cost ${num(current.cost, 3)}, likelihood ${pct(current.probability ?? 0)}. ${trace.relaxations} relaxations, ${trace.decreaseKeys} decrease-key operations in total.`
                  : `Depth ${current.depth}. ${trace.edgesExamined} edges examined in total.`}
              </div>
              {trace.algorithm === 'dfs' && trace.backEdges && trace.backEdges.length > 0 && (
                <div className="text-warn">Back edges (cycles): {trace.backEdges.map(([a, b]) => `${a}→${b}`).join(', ')}</div>
              )}
            </div>
          )}
          {highlightPath && !trace && (
            <div className="absolute top-3 left-3 right-14 w-fit rounded-[12px] bg-raised/95 border border-danger/25 shadow-[var(--shadow-pop)] px-3 py-2 text-[12.5px] flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="flex items-center gap-1.5 text-crit font-medium"><span aria-hidden className="w-4 h-[3px] rounded-full bg-danger" />Attack path</span>
              <span className="mono text-fg-2">{highlightPath.join(' → ')}</span>
              <button aria-label="Clear highlighted path" onClick={() => setHighlightPath(null)} className="text-fg-3 hover:text-fg"><X className="size-3.5" /></button>
            </div>
          )}
          <div className="absolute left-3 bottom-3 max-w-[calc(100%-1.5rem)] rounded-[10px] bg-canvas/90 border border-white/10 backdrop-blur-sm px-3 py-2 pointer-events-none">
            <CanvasLegend onDark />
          </div>
        </div>
      </div>

      {selected && (
        <aside className="w-[390px] shrink-0 border-l hairline bg-raised min-h-0 hidden md:flex flex-col">
          <DeviceDrawer id={selected} onClose={() => select(null)} />
        </aside>
      )}

      {dialog && (
        <Dialog onClose={() => setDialog(null)} title={dialog === 'device' ? 'Add a device' : 'Add a connection'}>
          {dialog === 'device' ? (
            <AddDeviceForm onDone={async (spec) => {
              const r = await run('addDevice', spec, { mutates: true, success: `${spec.id} added to ${SEGMENT_SHORT[spec.segment as string] ?? spec.segment}` });
              if (r) { setDialog(null); select(spec.id as string); }
            }} segments={topology.segments.map((s) => ({ key: s.key, name: s.name }))} />
          ) : (
            <AddLinkForm devices={topology.devices.map((d) => d.id)} protocols={topology.protocols.map((p) => p.protocol)} defaultFrom={selected ?? ''}
              onDone={async (spec) => {
                const r = await run('addConnection', spec, { mutates: true, success: `Connection ${spec.from} → ${spec.to} added` });
                if (r) setDialog(null);
              }} />
          )}
        </Dialog>
      )}
    </div>
  );
}

function Dialog({ title, children, onClose }: { title: string; children: React.ReactNode; onClose: () => void }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 bg-headline/35 backdrop-blur-[2px] grid place-items-center p-4" onMouseDown={onClose}>
      <div role="dialog" aria-modal="true" aria-label={title} className="w-full max-w-[540px] p-6 rounded-[14px] bg-raised border border-hairline shadow-[var(--shadow-pop)]" onMouseDown={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-5">
          <h2 className="display text-[24px]">{title}</h2>
          <button onClick={onClose} aria-label="Close dialog" className="text-fg-3 hover:text-fg"><X className="size-4" /></button>
        </div>
        {children}
      </div>
    </div>
  );
}

function AddDeviceForm({ onDone, segments }: { onDone: (spec: Record<string, unknown>) => void; segments: { key: string; name: string }[] }) {
  const [f, setF] = useState({ id: '', name: '', ip: '', hostname: '', type: 'server', segment: 'SRV', criticality: '3', exposure: '0.3', os: '' });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <form className="grid grid-cols-2 gap-3" onSubmit={(e) => { e.preventDefault(); onDone({ ...f, criticality: +f.criticality, exposure: +f.exposure }); }}>
      <Field label="Device ID" hint="Letters, digits and hyphens"><input required className={inputCls} value={f.id} onChange={set('id')} placeholder="APP-CRM-01" pattern="[A-Za-z0-9_\-]+" /></Field>
      <Field label="Name"><input className={inputCls} value={f.name} onChange={set('name')} placeholder="CRM application server" /></Field>
      <Field label="IP address"><input className={inputCls} value={f.ip} onChange={set('ip')} placeholder="10.20.0.70" /></Field>
      <Field label="Hostname"><input className={inputCls} value={f.hostname} onChange={set('hostname')} placeholder="crm01.corp.northwind.local" /></Field>
      <Field label="Type">
        <select className={inputCls} value={f.type} onChange={set('type')}>
          {Object.entries(TYPE_LABEL).filter(([k]) => k !== 'internet').map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
      </Field>
      <Field label="Segment">
        <select className={inputCls} value={f.segment} onChange={set('segment')}>
          {segments.filter((s) => s.key !== 'INET').map((s) => <option key={s.key} value={s.key}>{s.name}</option>)}
        </select>
      </Field>
      <Field label="Criticality (1 to 5)"><input type="number" min={1} max={5} className={inputCls} value={f.criticality} onChange={set('criticality')} /></Field>
      <Field label="Exposure (0 to 1)"><input type="number" min={0} max={1} step={0.1} className={inputCls} value={f.exposure} onChange={set('exposure')} /></Field>
      <div className="col-span-2 flex justify-end gap-2 mt-2">
        <Button type="submit" tone="primary">Add device</Button>
      </div>
    </form>
  );
}

function AddLinkForm({ devices, protocols, defaultFrom, onDone }: { devices: string[]; protocols: string[]; defaultFrom: string; onDone: (s: Record<string, unknown>) => void }) {
  const [from, setFrom] = useState(defaultFrom || devices[0]);
  const [to, setTo] = useState(devices[1]);
  const [protocol, setProtocol] = useState('SMB');
  return (
    <form className="grid grid-cols-2 gap-3" onSubmit={(e) => { e.preventDefault(); onDone({ from, to, protocol }); }}>
      <Field label="From (attacker position)"><Select value={from} onChange={setFrom}>{devices.map((d) => <option key={d}>{d}</option>)}</Select></Field>
      <Field label="To (reachable device)"><Select value={to} onChange={setTo}>{devices.map((d) => <option key={d}>{d}</option>)}</Select></Field>
      <Field label="Protocol" hint="Sets the base hop likelihood and ATT&CK technique"><Select value={protocol} onChange={setProtocol}>{protocols.map((p) => <option key={p}>{p}</option>)}</Select></Field>
      <div className="col-span-2 text-[12px] text-fg-3">A directed connection means an attacker controlling the first device could attempt to move to the second. The edge is added to the adjacency list and every analysis is recalculated.</div>
      <div className="col-span-2 flex justify-end"><Button type="submit" tone="primary">Add connection</Button></div>
    </form>
  );
}
