import { useEffect, useMemo, useState } from 'react';
import { Map as MapIcon, Play, ShieldAlert } from 'lucide-react';
import { useSentinel, navigate } from '../store';
import { call } from '../api';
import type { AttackPath, DeviceBrief, Investigation } from '../types';
import { Bar, Button, Empty, Nowrap, PageHeader, Panel, Select, Spinner, Stat, Tag } from '../components/ui';
import { PathChain, PathFacts } from '../components/PathView';
import { HeapTree } from '../components/HeapTree';
import { FACTOR_LABEL } from '../components/DeviceDrawer';
import { actionTone, clsx, pct, SEGMENT_SHORT } from '../lib/format';

interface Compare {
  reachable: boolean;
  message?: string;
  source: DeviceBrief;
  target: DeviceBrief;
  routes: AttackPath[];
  alternatives: AttackPath[];
  pathsFound: number;
  truncated: boolean;
  nodesExpanded: number;
  explanation: string;
}

interface Reachers {
  target: DeviceBrief;
  reachers: (DeviceBrief & { hops: number; cost: number; probability: number; exposure: number; path: AttackPath })[];
  entryPoints: (DeviceBrief & { hops: number; cost: number; probability: number; path: AttackPath })[];
  bySegment: Record<string, number>;
  count: number;
  method: string;
}

export function InvestigationPage() {
  const { topology, investigation, setInvestigation, run, overview, scenarios } = useSentinel();
  const [busy, setBusy] = useState(false);
  const [addSource, setAddSource] = useState('');

  const compromised = topology?.devices.filter((d) => d.status === 'compromised') ?? [];
  const scenario = scenarios.find((s) => s.id === overview?.scenario);

  const runInvestigation = async (source?: string) => {
    setBusy(true);
    const r = await run<Investigation>('investigate', source ? { source } : {}, { mutates: true, success: 'Investigation complete' });
    if (r) setInvestigation(r);
    setBusy(false);
  };

  if (!topology) return null;

  // Headline from the latest engine investigation only.
  const im = investigation?.metrics;
  const from = investigation?.sources.map((x) => x.id).join(', ');
  const title = investigation && im
    ? <>{im.reachable} device{im.reachable === 1 ? ' is' : 's are'} potentially reachable from <Nowrap>{from}</Nowrap>.</>
    : 'Investigation workspace';
  const metric = investigation && im
    ? `${im.criticalExposed} crown jewel${im.criticalExposed === 1 ? '' : 's'} exposed, ${im.pathsToCrownJewels} simple paths to them; the most probable route has an estimated ${pct(im.cheapestProbability)} likelihood.`
    : undefined;

  return (
    <div className="px-5 py-8 lg:px-10 lg:py-10 space-y-8 max-w-[1440px]">
      <PageHeader context={investigation ? 'Investigation workspace' : 'Investigation'} title={title} metric={metric} actions={
        <>
          <Select value={addSource} onChange={setAddSource} className="w-[220px]">
            <option value="">Add a compromised device</option>
            {topology.devices.filter((d) => d.status === 'normal').map((d) => <option key={d.id} value={d.id}>{d.id}, {d.name}</option>)}
          </Select>
          <Button disabled={!addSource} onClick={async () => {
            await run('setCompromised', { id: addSource, value: true }, { mutates: true, success: `${addSource} marked as compromised (simulation)` });
            setAddSource('');
          }}>Mark</Button>
          <Button tone="primary" disabled={busy || compromised.length === 0} onClick={() => runInvestigation()}>
            <Play className="size-4" />{busy ? 'Running' : 'Run investigation'}
          </Button>
        </>
      }>
        Choose the devices to treat as compromised, then run the pipeline. Each stage below is a real data-structure operation in the C++ engine, and its counts come from that run.
      </PageHeader>

      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <span className="text-fg-3">Simulated compromise:</span>
        {compromised.length === 0 && <span className="text-fg-2">none</span>}
        {compromised.map((d) => (
          <span key={d.id} className="inline-flex items-center gap-1.5 rounded-full bg-danger/8 border border-danger/25 text-crit pl-2.5 pr-1 h-7 mono text-[12.5px]">
            <ShieldAlert className="size-3.5" />{d.id}
            <button aria-label={`Clear compromise of ${d.id}`} className="rounded-full hover:bg-danger/15 px-1.5" onClick={() => run('setCompromised', { id: d.id, value: false }, { mutates: true })}>×</button>
          </span>
        ))}
      </div>

      {scenario?.id === 'B' && <ReachersPanel defaultTarget={scenario.start} />}

      {!investigation ? (
        <Panel>
          {busy ? <div className="py-6"><Spinner label="Running BFS, DFS, Dijkstra and the priority queue" /></div> : compromised.length === 0 ? (
            <Empty title="No device is marked as compromised" action={
              <Button tone="primary" onClick={() => runInvestigation(scenario?.id === 'B' ? 'WEB-PORTAL-01' : scenario?.start === 'INTERNET' ? 'INTERNET' : 'WS-FIN-01')}>
                <Play className="size-4" />Start from {scenario?.id === 'B' ? 'WEB-PORTAL-01' : scenario?.start === 'INTERNET' ? 'INTERNET' : 'WS-FIN-01'}
              </Button>
            }>
              Pick a starting device above, or start from the scenario's suggested entry point. Sentinel treats it as attacker-controlled and works out where an attacker could go next.
            </Empty>
          ) : (
            <Empty title="Ready to investigate" action={<Button tone="primary" onClick={() => runInvestigation()}><Play className="size-4" />Run investigation</Button>}>
              {compromised.map((d) => d.id).join(', ')} {compromised.length === 1 ? 'is' : 'are'} marked as compromised. Running the investigation computes the blast radius, attack paths and priorities.
            </Empty>
          )}
        </Panel>
      ) : (
        <InvestigationResults inv={investigation} />
      )}
    </div>
  );
}

function Pipeline({ inv }: { inv: Investigation }) {
  const stages = [
    { t: 'Hash lookup', d: `Bucket ${inv.lookup[0]?.bucket} of ${inv.lookup[0]?.capacity}, ${inv.lookup[0]?.comparisons} key comparison${inv.lookup[0]?.comparisons === 1 ? '' : 's'}`, s: 'Separate chaining' },
    { t: 'BFS', d: `${inv.bfs.order.length} visited, ${inv.bfs.edgesExamined} edges examined`, s: `${inv.bfs.layers.length - 1} hop layers` },
    { t: 'DFS', d: `${inv.dfs.order.length} discovered, ${inv.dfs.backEdges.length} back edges`, s: inv.dfs.cycleExample.length ? `Cycle: ${inv.dfs.cycleExample.join(' → ')}` : 'No cycles' },
    { t: 'Dijkstra', d: `${inv.dijkstra.relaxations} relaxations, ${inv.dijkstra.decreaseKeys} decrease-keys`, s: `${inv.dijkstra.heapComparisons} heap comparisons` },
    { t: 'Vulnerabilities', d: `${inv.vulnHeap.built} open records on reachable devices`, s: `Heapified in ${inv.vulnHeap.heapifyComparisons} comparisons` },
    { t: 'Min-heap queue', d: `${inv.queue.length} targets extracted`, s: `${inv.heap.comparisons} comparisons, ${inv.heap.swaps} swaps` },
    { t: 'AVL risk index', d: `${inv.avl.rotationCount} rotations, height ${inv.avl.height}`, s: `${inv.avl.size} devices indexed` },
    { t: 'Explanation', d: `${inv.narrative.length} findings written`, s: 'Rule-based, deterministic' },
  ];
  return (
    <ol className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-px rounded-[14px] overflow-hidden border border-hairline bg-hairline">
      {stages.map((st, i) => (
        <li key={st.t} className="bg-surface p-3.5 min-w-0">
          <div className="flex items-center gap-2">
            <span className="size-5 rounded-full grid place-items-center text-[10.5px] mono bg-primary text-white">{i + 1}</span>
            <span className="text-[13px] font-medium text-headline">{st.t}</span>
          </div>
          <div className="text-[12px] text-fg-2 mt-1.5 leading-snug">{st.d}</div>
          <div className="text-[11px] text-fg-3 mt-0.5 leading-snug truncate" title={st.s}>{st.s}</div>
        </li>
      ))}
    </ol>
  );
}

function InvestigationResults({ inv }: { inv: Investigation }) {
  const { setHighlightPath, select } = useSentinel();
  const m = inv.metrics;
  const showOnMap = (p: AttackPath) => {
    setHighlightPath(p.nodes.map((n) => n.id));
    select(null);
    navigate('topology');
  };
  const [target, setTarget] = useState(inv.paths[0]?.target ?? '');

  return (
    <div className="space-y-6">
      <div className="text-[12.5px] text-fg-3">{inv.disclaimer}</div>
      <Pipeline inv={inv} />

      <div className="panel p-6 grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-6">
        <Stat label="Potentially reachable devices" value={m.reachable} tone="signal" />
        <Stat label="Crown jewels exposed" value={m.criticalExposed} tone={m.criticalExposed ? 'warn' : 'ok'} />
        <Stat label="Vulnerable reachable systems" value={m.vulnerableReachable} sub="Open CVSS ≥ 7.0" />
        <Stat label="Segments affected" value={m.segmentsAffected} />
        <Stat label="Simple paths to crown jewels" value={m.pathsToCrownJewels} sub="DFS census, ≤ 6 hops" />
        <Stat label="Most probable route" value={pct(m.cheapestProbability)} sub={m.cheapestCost !== null ? `Cost ${m.cheapestCost.toFixed(2)}` : 'Unreachable'} tone="crit" />
      </div>

      <div className="grid xl:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)] gap-6">
        <Panel title="Blast radius by BFS hop layer" aside={`${inv.bfs.edgesExamined} edges examined`}>
          <div className="flex gap-3 overflow-x-auto pb-1">
            {inv.blast.layers.map((layer, h) => (
              <div key={h} className="min-w-[150px] flex-1">
                <div className="text-[12px] text-fg-2 mb-1.5">{h === 0 ? 'Compromised' : `${h} hop${h > 1 ? 's' : ''} away`} <span className="text-fg-3">({layer.length})</span></div>
                <ul className="space-y-1">
                  {layer.map((d) => (
                    <li key={d.id}>
                      <button onClick={() => { select(d.id); navigate('topology'); }}
                        className={clsx('w-full text-left rounded-md px-2 py-1 border text-[12px] hover:border-subtle',
                          d.status === 'compromised' ? 'border-danger/35 bg-danger/8' : d.criticality >= 5 ? 'border-amber/50 bg-amber/10' : 'border-hairline bg-raised')}>
                        <div className="flex justify-between gap-2">
                          <span className="mono truncate">{d.id}</span>
                          {h > 0 && <span className="text-fg-3 mono">{pct(d.probability)}</span>}
                        </div>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
          {inv.blast.segments && (
            <div className="mt-3 flex flex-wrap gap-1.5">
              {Object.entries(inv.blast.segments).map(([s, n]) => <Tag key={s}>{SEGMENT_SHORT[s] ?? s}: {n}</Tag>)}
            </div>
          )}
        </Panel>

        <Panel title="Findings">
          <ol className="space-y-3">
            {inv.narrative.map((line, i) => (
              <li key={i} className="grid grid-cols-[18px_1fr] gap-2 text-[13px] leading-relaxed">
                <span className="text-fg-3 text-xs mt-0.5">{i + 1}</span>
                <span className={i === inv.narrative.length - 1 ? 'text-fg-3' : 'text-fg-2'}>{line}</span>
              </li>
            ))}
          </ol>
          <div className="mt-4 grid grid-cols-2 gap-2 text-[12px]">
            {([
              ['Confirmed (simulated) compromise', inv.classification.compromised, 'crit'],
              ['Potentially reachable', inv.classification.reachable, 'signal'],
              ['Vulnerable and reachable', inv.classification.vulnerable, 'warn'],
              ['Critical assets exposed', inv.classification.criticalExposed, 'violet'],
            ] as const).map(([label, ids, tone]) => (
              <details key={label} className="rounded-[8px] border border-hairline bg-raised p-2.5">
                <summary className="cursor-pointer text-fg-2"><Tag tone={tone}>{ids.length}</Tag> {label}</summary>
                <div className="mt-1.5 mono text-[11px] text-fg-3 leading-relaxed">{ids.join(', ') || 'None'}</div>
              </details>
            ))}
          </div>
        </Panel>
      </div>

      <Panel title="Most probable attack paths to crown jewels" aside="Dijkstra on cost = −ln(p)">
        {inv.paths.length === 0 && <div className="text-fg-2 text-[13px]">No crown-jewel asset is reachable from the compromised set.</div>}
        <ul className="divide-y divide-hairline">
          {inv.paths.map((p) => (
            <li key={p.target} className="py-4 grid lg:grid-cols-[180px_minmax(0,1fr)_auto] gap-4 items-start">
              <div>
                <div className="mono text-[13px] text-headline font-medium">{p.target}</div>
                <div className="text-[12px] text-fg-3">{p.nodes[p.nodes.length - 1]?.name}</div>
                <div className="text-[11.5px] text-fg-3 mt-1">{p.alternativePaths}{p.censusTruncated ? '+' : ''} simple paths, BFS minimum {p.bfsHops} hops</div>
              </div>
              <div className="space-y-2 min-w-0">
                <PathChain path={p} />
                <PathFacts path={p} />
              </div>
              <div className="flex lg:flex-col gap-2">
                <Button size="sm" onClick={() => showOnMap(p)}><MapIcon className="size-3.5" />Show on map</Button>
                <Button size="sm" tone="ghost" onClick={() => { setTarget(p.target); document.getElementById('compare')?.scrollIntoView({ behavior: 'smooth' }); }}>Compare routes</Button>
              </div>
            </li>
          ))}
        </ul>
      </Panel>

      <ComparePanel source={inv.sources[0]?.id} target={target} setTarget={setTarget} />

      <QueuePanel inv={inv} />

      <div className="grid lg:grid-cols-2 gap-6">
        <Panel title="Vulnerability priority queue" aside="Floyd heapify, then extract-min">
          <div className="overflow-x-auto">
          <table className="w-full text-[13px] min-w-[440px]">
            <thead><tr className="text-fg-3 text-[12px] text-left"><th className="font-medium pb-2">#</th><th className="font-medium pb-2">Vulnerability</th><th className="font-medium pb-2">Device</th><th className="font-medium pb-2 text-right">Priority</th></tr></thead>
            <tbody>
              {inv.vulnQueue.map((v, i) => (
                <tr key={v.record} className="border-t hairline hover:bg-tint/50">
                  <td className="py-2 text-fg-3 mono">{i + 1}</td>
                  <td className="py-2"><span className="mono text-headline">{v.vuln}</span>{v.kev && <Tag tone="crit" className="ml-1.5">KEV</Tag>}<div className="text-[12px] text-fg-3">{v.name}</div></td>
                  <td className="py-2 mono text-fg-2">{v.device}</td>
                  <td className="py-2 text-right mono">{v.priority.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
          <p className="text-[11.5px] text-fg-3 mt-3">Priority = 40 × CVSS/10 + 20 × criticality/5 + 20 × reach + 10 × KEV + 10 × exposure.</p>
        </Panel>
        <Panel title="AVL risk index after this investigation" aside={`${inv.avl.rotationCount} rotations`}>
          <ol className="space-y-1.5">
            {inv.avl.top.map((t, i) => (
              <li key={t.id} className="grid grid-cols-[18px_1fr_120px_40px] gap-2 items-center text-[13px]">
                <span className="text-fg-3 text-xs">{i + 1}</span>
                <span className="min-w-0 truncate"><span className="mono">{t.id}</span> <span className="text-fg-3">{t.name}</span></span>
                <Bar value={t.score} tone={t.score >= 65 ? 'crit' : t.score >= 40 ? 'warn' : 'track'} />
                <span className="text-right mono">{t.score.toFixed(1)}</span>
              </li>
            ))}
          </ol>
          {inv.avl.rotations.length > 0 && (
            <div className="mt-4">
              <div className="text-[12px] text-fg-2 mb-1.5">Rotations performed while re-keying changed scores</div>
              <div className="flex flex-wrap gap-1.5">
                {inv.avl.rotations.slice(0, 24).map((r, i) => <Tag key={i} tone={r.kind.length === 2 && r.kind[0] !== r.kind[1] ? 'violet' : 'link'}>{r.kind} at {r.pivot}</Tag>)}
              </div>
            </div>
          )}
          <p className="text-[11.5px] text-fg-3 mt-3">Each changed score is an erase of the old key and an insert of the new key, both O(log n). In-order traversal lists devices from most to least risky.</p>
        </Panel>
      </div>
    </div>
  );
}

function QueuePanel({ inv }: { inv: Investigation }) {
  const trace = inv.heap.trace;
  const firstExtract = trace.findIndex((t) => t.op === 'extract-min');
  const [i, setI] = useState(firstExtract > 0 ? firstExtract - 1 : 0);
  const [open, setOpen] = useState<string | null>(inv.queue[0]?.id ?? null);
  useEffect(() => setI(firstExtract > 0 ? firstExtract - 1 : 0), [inv, firstExtract]);
  const st = trace[i];
  const moved = useMemo(() => Array.from(new Set((st?.moves ?? []).flat())), [st]);
  return (
    <Panel title="Investigation queue" aside="Indexed min-heap keyed by 100 − risk">
      <div className="grid xl:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)] gap-6">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 mb-3 text-[12.5px]">
            <Button size="sm" onClick={() => setI(Math.max(0, i - 1))} disabled={i === 0}>Previous</Button>
            <Button size="sm" onClick={() => setI(Math.min(trace.length - 1, i + 1))} disabled={i >= trace.length - 1}>Next</Button>
            <input type="range" min={0} max={trace.length - 1} value={i} onChange={(e) => setI(+e.target.value)} className="flex-1 min-w-[120px]" aria-label="Heap operation" />
            <span className="text-fg-2 mono">{i + 1} / {trace.length}</span>
          </div>
          {st && (
            <div className="text-[13px] mb-2">
              <Tag tone={st.op === 'insert' ? 'link' : 'signal'}>{st.op}</Tag>{' '}
              <span className="mono">{st.id}</span> <span className="text-fg-3">key {st.key.toFixed(1)}</span>
              <span className="text-fg-3">, {st.moves.length} swap{st.moves.length === 1 ? '' : 's'} to restore the heap property</span>
            </div>
          )}
          {st && <HeapTree items={st.array.map((a) => ({ label: a.id, key: a.key }))} moved={moved} height={280} />}
          <p className="text-[11.5px] text-fg-3 mt-3">
            Reachable devices are inserted one by one (sift-up), then the most urgent target is extracted repeatedly (swap root with last, sift-down). Lower key = higher risk.
          </p>
        </div>
        <div className="min-w-0">
          <ol className="space-y-1">
            {inv.queue.map((q) => (
              <li key={q.id} className="rounded-[10px] border border-hairline bg-raised">
                <button onClick={() => setOpen(open === q.id ? null : q.id)} className="w-full grid grid-cols-[22px_1fr_auto_auto] gap-2 items-center px-2.5 py-2 text-left">
                  <span className="text-fg-3 text-xs">{q.rank}</span>
                  <span className="min-w-0"><span className="block truncate text-[13px]">{q.name}</span><span className="mono text-[11px] text-fg-3">{q.id}, {q.hops} hop{q.hops === 1 ? '' : 's'}, reach {pct(q.probability)}</span></span>
                  <Tag tone={actionTone(q.risk.action)}>{q.risk.action}</Tag>
                  <span className="mono text-[13px] font-medium text-headline w-10 text-right">{q.risk.score.toFixed(1)}</span>
                </button>
                {open === q.id && (
                  <div className="px-3 pb-3 grid grid-cols-[1fr_auto] gap-x-3 gap-y-1 text-[12px]">
                    {(Object.keys(FACTOR_LABEL) as (keyof typeof FACTOR_LABEL)[]).map((f) => (
                      <div key={f} className="contents">
                        <span className="text-fg-2">{FACTOR_LABEL[f]}</span>
                        <span className="mono text-fg-3">{q.risk.weights[f].toFixed(2)} × {q.risk.factors[f].toFixed(2)} = <span className="text-fg">{q.risk.contributions[f].toFixed(1)}</span></span>
                      </div>
                    ))}
                  </div>
                )}
              </li>
            ))}
          </ol>
        </div>
      </div>
    </Panel>
  );
}

function ComparePanel({ source, target, setTarget }: { source?: string; target: string; setTarget: (t: string) => void }) {
  const { topology, setHighlightPath, select } = useSentinel();
  const [data, setData] = useState<Compare | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [from, setFrom] = useState(source ?? '');
  useEffect(() => { if (source) setFrom(source); }, [source]);
  useEffect(() => {
    if (!from || !target) return;
    setErr(null);
    call<Compare>('comparePaths', { source: from, target }).then(setData).catch((e) => setErr(e.message));
  }, [from, target]);
  if (!topology) return null;
  const tones = ['link', 'signal', 'violet'] as const;
  return (
    <div id="compare">
      <Panel title="Attack path comparison" aside={data && data.reachable ? `${data.pathsFound}${data.truncated ? '+' : ''} simple paths enumerated, ${data.nodesExpanded} DFS expansions` : undefined}>
        <div className="flex flex-wrap gap-2 items-center mb-4 text-[13px]">
          <span className="text-fg-3">From</span>
          <Select value={from} onChange={setFrom} className="w-[200px] h-8">{topology.devices.map((d) => <option key={d.id}>{d.id}</option>)}</Select>
          <span className="text-fg-3">to</span>
          <Select value={target} onChange={setTarget} className="w-[200px] h-8">
            {topology.devices.map((d) => <option key={d.id} value={d.id}>{d.id}{d.criticality >= 5 ? ' (crown jewel)' : ''}</option>)}
          </Select>
        </div>
        {err && <div className="text-crit text-[13px]">{err}</div>}
        {data && !data.reachable && <div className="text-fg-2 text-[13px]">{data.message}</div>}
        {data && data.reachable && (
          <>
            <div className="grid lg:grid-cols-3 gap-5">
              {data.routes.map((r, i) => (
                <div key={r.label} className="rounded-[12px] border border-hairline bg-raised p-4 flex flex-col gap-3 min-w-0">
                  <div className="flex items-center justify-between">
                    <span className="display text-[18px]">{r.label}</span>
                    <Tag tone={tones[i]}>{r.algorithm}</Tag>
                  </div>
                  <div className="grid grid-cols-3 gap-2 text-center">
                    <div><div className="display text-[20px]">{r.hopCount}</div><div className="text-[11px] text-fg-3">hops</div></div>
                    <div><div className="display text-[20px]">{r.cost.toFixed(2)}</div><div className="text-[11px] text-fg-3">cost</div></div>
                    <div><div className="display text-[20px]">{pct(r.probability)}</div><div className="text-[11px] text-fg-3">likelihood</div></div>
                  </div>
                  <PathChain path={r} compact />
                  <p className="text-[12px] text-fg-2 leading-relaxed">{r.why}</p>
                  {r.severityTotal !== undefined && <div className="text-[12px] text-fg-3">Total open severity along the route: {r.severityTotal.toFixed(1)}</div>}
                  <Button size="sm" className="mt-auto self-start" onClick={() => { setHighlightPath(r.nodes.map((n) => n.id)); select(null); navigate('topology'); }}>
                    <MapIcon className="size-3.5" />Show on map
                  </Button>
                </div>
              ))}
            </div>
            <p className="text-[12.5px] text-fg-2 mt-4 max-w-[90ch]">{data.explanation}</p>
            {data.alternatives.length > 0 && (
              <details className="mt-3">
                <summary className="cursor-pointer text-[13px] text-fg-2">Top {data.alternatives.length} enumerated paths by likelihood</summary>
                <ul className="mt-2 space-y-2">
                  {data.alternatives.map((a, i) => (
                    <li key={i} className="flex flex-wrap items-center gap-3 text-[12px]">
                      <span className="w-12 text-fg-3 mono">{pct(a.probability)}</span>
                      <span className="mono text-fg-2">{a.nodes.map((n) => n.id).join(' → ')}</span>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </>
        )}
      </Panel>
    </div>
  );
}

export function ReachersPanel({ defaultTarget }: { defaultTarget: string }) {
  const { topology, run, setInvestigation, setHighlightPath, select } = useSentinel();
  const [target, setTarget] = useState(defaultTarget);
  const [data, setData] = useState<Reachers | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const { revision } = useSentinel();
  useEffect(() => {
    call<Reachers>('reachers', { target }).then((d) => { setData(d); setErr(null); }).catch((e) => setErr(e.message));
  }, [target, revision]);
  if (!topology) return null;
  return (
    <Panel title="Who could reach this asset?" aside="Reverse reachability: BFS and Dijkstra on the transposed graph">
      <div className="flex flex-wrap items-center gap-2 mb-4 text-[13px]">
        <span className="text-fg-3">Asset</span>
        <Select value={target} onChange={setTarget} className="w-[240px] h-8">
          {topology.devices.filter((d) => d.criticality >= 4).map((d) => <option key={d.id} value={d.id}>{d.id}, {d.name}</option>)}
        </Select>
        {data && <span className="text-fg-2">{data.count} devices have at least one route to it.</span>}
      </div>
      {err && <div className="text-crit text-[13px]">{err}</div>}
      {data && (
        <div className="grid lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] gap-5">
          <div>
            <h3 className="text-[13px] font-medium text-headline mb-2.5">Internet-facing entry points</h3>
            {data.entryPoints.length === 0 && <div className="text-fg-2 text-[13px]">No internet-facing system can reach it.</div>}
            <ul className="space-y-3">
              {data.entryPoints.map((e) => (
                <li key={e.id} className="rounded-[12px] border border-hairline bg-raised p-3.5 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span><span className="mono">{e.id}</span> <span className="text-fg-3 text-[12px]">{e.name}</span></span>
                    <span className="flex gap-1.5">
                      <Button size="sm" onClick={() => { setHighlightPath(e.path.nodes.map((n) => n.id)); select(null); navigate('topology'); }}>Map</Button>
                      <Button size="sm" tone="danger" onClick={async () => {
                        const r = await run<Investigation>('investigate', { source: e.id }, { mutates: true, success: `Investigating from ${e.id}` });
                        if (r) setInvestigation(r);
                      }}>Investigate from here</Button>
                    </span>
                  </div>
                  <PathChain path={e.path} compact />
                  <PathFacts path={e.path} />
                </li>
              ))}
            </ul>
          </div>
          <div>
            <h3 className="text-[13px] font-medium text-headline mb-2.5">All devices that can reach it, easiest first</h3>
            <div className="flex flex-wrap gap-1.5 mb-3">
              {Object.entries(data.bySegment).map(([s, n]) => <Tag key={s}>{SEGMENT_SHORT[s] ?? s}: {n}</Tag>)}
            </div>
            <ul className="max-h-[360px] overflow-y-auto pr-1 space-y-1">
              {data.reachers.map((r) => (
                <li key={r.id} className="grid grid-cols-[1fr_60px_52px] gap-2 items-center text-[12.5px] px-1 py-1.5 border-b hairline last:border-b-0">
                  <span className="mono truncate">{r.id}</span>
                  <Bar value={r.probability * 100} />
                  <span className="text-right text-fg-2 mono">{pct(r.probability)}</span>
                </li>
              ))}
            </ul>
            <p className="text-[11.5px] text-fg-3 mt-2">{data.method}</p>
          </div>
        </div>
      )}
    </Panel>
  );
}
