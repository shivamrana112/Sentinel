import { useEffect, useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, Download, FileJson, Pause, Play, Printer, RefreshCw } from 'lucide-react';
import { useSentinel } from '../store';
import { call } from '../api';
import { useEngine } from '../lib/useEngine';
import type { AttackPath, DeviceBrief, Metrics, QueueItem, TimelineEvent } from '../types';
import { Button, Empty, Panel, Spinner, Tag } from '../components/ui';
import { PathChain } from '../components/PathView';
import { clsx, download, pct } from '../lib/format';

interface Report {
  title: string; organisation: string; scenario: string; disclaimer: string;
  compromised: DeviceBrief[]; metrics: Metrics; baseline: Metrics | null; investigated: boolean;
  narrative?: string[]; paths?: AttackPath[]; queue?: QueueItem[];
  vulnQueue?: { vuln: string; name: string; device: string; cvss: number; kev: boolean; priority: number }[];
  recommendations: { action: string; effect: string; kind: string }[];
  interventions: string[];
  timeline: TimelineEvent[];
}

const KIND_TONE: Record<string, string> = { compromise: 'crit', discovery: 'signal', paths: 'signal', priority: 'link', intervention: 'ok', change: 'warn', scenario: 'fg-3', report: 'violet' };
const KIND_LABEL: Record<string, string> = { compromise: 'Compromise', discovery: 'Discovery', paths: 'Attack paths', priority: 'Prioritisation', intervention: 'Intervention', change: 'Network change', scenario: 'Scenario', report: 'Report' };

function toMarkdown(r: Report): string {
  const m = r.metrics;
  const lines = [
    `# ${r.title}`, '', `${r.organisation}, scenario ${r.scenario}`, '', `> ${r.disclaimer}`, '',
    '## Summary', '',
    `- Simulated compromise: ${r.compromised.map((c) => c.id).join(', ') || 'none'}`,
    `- Potentially reachable devices: ${m.reachable}`,
    `- Crown jewels exposed: ${m.criticalExposed}`,
    `- Vulnerable reachable systems: ${m.vulnerableReachable}`,
    `- Simple paths to crown jewels (<= 6 hops): ${m.pathsToCrownJewels}`,
    `- Most probable route likelihood: ${pct(m.cheapestProbability)}`, '',
  ];
  if (r.narrative) lines.push('## Findings', '', ...r.narrative.map((n) => `- ${n}`), '');
  if (r.paths?.length) {
    lines.push('## Attack paths to crown jewels', '', '| Target | Route | Hops | Likelihood | Techniques |', '|---|---|---|---|---|');
    for (const p of r.paths) lines.push(`| ${p.target} | ${p.nodes.map((n) => n.id).join(' > ')} | ${p.hopCount} | ${pct(p.probability)} | ${p.techniqueChain} |`);
    lines.push('');
  }
  if (r.queue?.length) {
    lines.push('## Investigation priorities', '', '| Rank | Device | Risk | Action |', '|---|---|---|---|');
    for (const q of r.queue) lines.push(`| ${q.rank} | ${q.id} | ${q.risk.score.toFixed(1)} | ${q.risk.action} |`);
    lines.push('');
  }
  lines.push('## Recommended defensive actions', '', ...r.recommendations.map((x) => `- **${x.action}.** ${x.effect}`), '');
  if (r.interventions.length) lines.push('## Interventions applied in the simulator', '', ...r.interventions.map((x) => `- ${x}`), '');
  lines.push('## Timeline', '', ...r.timeline.map((e) => `- [${(e.t / 1000).toFixed(1)}s] ${e.title}: ${e.detail}`));
  return lines.join('\n');
}

export function ReportsPage() {
  const { overview, revision } = useSentinel();
  const [report, setReport] = useState<Report | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const ev = useEngine<{ events: TimelineEvent[]; size: number; structure: string }>('events');

  const generate = async () => {
    setBusy(true);
    try { setReport(await call<Report>('report')); setErr(null); ev.reload(); } catch (e) { setErr((e as Error).message); }
    setBusy(false);
  };
  useEffect(() => { generate(); }, [revision]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="p-5 lg:p-7 space-y-5 max-w-[1500px]">
      <div className="flex flex-wrap items-end justify-between gap-4 no-print">
        <div>
          <h1 className="display text-[28px]">Reports and history</h1>
          <p className="text-fg-2 mt-1 max-w-[75ch]">The report is assembled by the engine from the latest investigation, choke-point analysis and interventions. The timeline is a doubly linked list, so replay steps forwards and backwards in constant time.</p>
        </div>
        <div className="flex gap-2">
          <Button onClick={generate} disabled={busy}><RefreshCw className="size-4" />Regenerate</Button>
          <Button disabled={!report} onClick={() => report && download(`sentinel-report-${report.scenario}.md`, toMarkdown(report), 'text/markdown')}><Download className="size-4" />Markdown</Button>
          <Button disabled={!report} onClick={() => report && download(`sentinel-report-${report.scenario}.json`, JSON.stringify(report, null, 2), 'application/json')}><FileJson className="size-4" />JSON</Button>
          <Button tone="primary" disabled={!report} onClick={() => window.print()}><Printer className="size-4" />Print or save PDF</Button>
        </div>
      </div>

      <div className="grid xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)] gap-5">
        <div className="min-w-0">
          {err && <div className="text-crit">{err}</div>}
          {!report ? <Spinner label="Assembling report" /> : <ReportView r={report} />}
        </div>
        <div className="no-print min-w-0">
          {ev.data ? <Replay events={ev.data.events} /> : <Spinner />}
          {overview && <div className="text-[11.5px] text-fg-3 mt-2">{overview.eventCount} events recorded this session.</div>}
        </div>
      </div>
    </div>
  );
}

function ReportView({ r }: { r: Report }) {
  const m = r.metrics;
  return (
    <article className="panel p-6 space-y-6 print-area">
      <header className="space-y-1">
        <div className="text-[12.5px] text-fg-3">{r.organisation}, scenario {r.scenario}</div>
        <h2 className="display text-[24px]">{r.title}</h2>
        <p className="text-[12.5px] text-warn/90 max-w-[80ch]">{r.disclaimer}</p>
      </header>
      <section>
        <h3 className="text-[14px] font-semibold mb-2">Summary</h3>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-x-6 gap-y-2 text-[13px]">
          <div><span className="text-fg-3">Simulated compromise</span><div>{r.compromised.map((c) => c.id).join(', ') || 'None'}</div></div>
          <div><span className="text-fg-3">Reachable devices</span><div>{m.reachable}{r.baseline && r.baseline.reachable !== m.reachable && <span className="text-fg-3"> (baseline {r.baseline.reachable})</span>}</div></div>
          <div><span className="text-fg-3">Crown jewels exposed</span><div>{m.criticalExposed}</div></div>
          <div><span className="text-fg-3">Vulnerable reachable systems</span><div>{m.vulnerableReachable}</div></div>
          <div><span className="text-fg-3">Paths to crown jewels</span><div>{m.pathsToCrownJewels}{r.baseline && r.baseline.pathsToCrownJewels !== m.pathsToCrownJewels && <span className="text-fg-3"> (baseline {r.baseline.pathsToCrownJewels})</span>}</div></div>
          <div><span className="text-fg-3">Most probable route</span><div>{pct(m.cheapestProbability)}</div></div>
        </div>
      </section>
      {!r.investigated && (
        <Empty title="No investigation has been run since the last change">Run an investigation to add findings, attack paths and priorities to this report.</Empty>
      )}
      {r.narrative && (
        <section>
          <h3 className="text-[14px] font-semibold mb-2">Findings</h3>
          <ul className="space-y-1.5 text-[13px] text-fg-2 list-disc pl-5">{r.narrative.map((n, i) => <li key={i}>{n}</li>)}</ul>
        </section>
      )}
      {r.paths && r.paths.length > 0 && (
        <section>
          <h3 className="text-[14px] font-semibold mb-2">Attack paths to crown jewels</h3>
          <div className="space-y-3">
            {r.paths.map((p) => (
              <div key={p.target} className="space-y-1.5">
                <div className="text-[13px]"><span className="mono">{p.target}</span> <span className="text-fg-3">likelihood {pct(p.probability)}, {p.hopCount} hops, {p.techniqueChain}</span></div>
                <PathChain path={p} compact />
              </div>
            ))}
          </div>
        </section>
      )}
      {r.queue && r.queue.length > 0 && (
        <section>
          <h3 className="text-[14px] font-semibold mb-2">Affected devices by investigation priority</h3>
          <table className="w-full text-[13px]">
            <thead><tr className="text-left text-fg-3 text-xs"><th className="font-normal pb-1">Rank</th><th className="font-normal pb-1">Device</th><th className="font-normal pb-1">Why</th><th className="font-normal pb-1 text-right">Risk</th></tr></thead>
            <tbody>
              {r.queue.map((q) => {
                const top = Object.entries(q.risk.contributions).sort((a, b) => b[1] - a[1]).slice(0, 2).map(([k]) => k);
                return (
                  <tr key={q.id} className="border-t hairline">
                    <td className="py-1.5 text-fg-3">{q.rank}</td>
                    <td className="py-1.5"><span className="mono">{q.id}</span> <span className="text-fg-3">{q.name}</span></td>
                    <td className="py-1.5 text-fg-2 text-[12px]">Driven mostly by {top.join(' and ')}</td>
                    <td className="py-1.5 text-right">{q.risk.score.toFixed(1)} <Tag tone={q.risk.action === 'Act' ? 'crit' : q.risk.action === 'Attend' ? 'warn' : 'ok'}>{q.risk.action}</Tag></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      )}
      <section>
        <h3 className="text-[14px] font-semibold mb-2">Suggested defensive actions</h3>
        <ol className="space-y-2 text-[13px]">
          {r.recommendations.map((x, i) => (
            <li key={i} className="grid grid-cols-[22px_1fr] gap-2">
              <span className="text-fg-3">{i + 1}.</span>
              <span><span className="text-fg">{x.action}.</span> <span className="text-fg-2">{x.effect}</span></span>
            </li>
          ))}
          {r.recommendations.length === 0 && <li className="text-fg-2">No measured recommendation: nothing is reachable from the current compromise.</li>}
        </ol>
        <p className="text-[11.5px] text-fg-3 mt-2">Every action is backed by a measured change: the engine applies it virtually and re-runs BFS or Dijkstra.</p>
      </section>
      {r.interventions.length > 0 && (
        <section>
          <h3 className="text-[14px] font-semibold mb-2">Interventions applied in the simulator</h3>
          <ul className="text-[13px] text-fg-2 list-disc pl-5 space-y-1">{r.interventions.map((x, i) => <li key={i}>{x}</li>)}</ul>
        </section>
      )}
    </article>
  );
}

function Replay({ events }: { events: TimelineEvent[] }) {
  const [i, setI] = useState(Math.max(0, events.length - 1));
  const [playing, setPlaying] = useState(false);
  useEffect(() => setI(Math.max(0, events.length - 1)), [events.length]);
  useEffect(() => {
    if (!playing) return;
    const t = setInterval(() => setI((x) => { if (x >= events.length - 1) { setPlaying(false); return x; } return x + 1; }), 900);
    return () => clearInterval(t);
  }, [playing, events.length]);
  const series = useMemo(() => {
    let last = 0;
    return events.map((e) => {
      const d = e.data as { reachable?: number; after?: { reachable: number } } | null;
      if (d?.reachable !== undefined) last = d.reachable;
      if (d?.after?.reachable !== undefined) last = d.after.reachable;
      return last;
    });
  }, [events]);
  if (events.length === 0) return <Panel title="Investigation replay"><div className="text-fg-2 text-[13px]">No events yet.</div></Panel>;
  const cur = events[i];
  const max = Math.max(1, ...series);
  return (
    <Panel title="Investigation replay" aside={`${events.length} events`}>
      <div className="flex items-center gap-2 mb-3">
        <Button size="sm" onClick={() => { setPlaying(false); setI(0); }}>Start</Button>
        <button aria-label="Previous event" onClick={() => { setPlaying(false); setI(Math.max(0, i - 1)); }} className="text-fg-3 hover:text-fg"><ChevronLeft className="size-5" /></button>
        <Button size="sm" tone="primary" onClick={() => { if (i >= events.length - 1) setI(0); setPlaying(!playing); }}>{playing ? <Pause className="size-3.5" /> : <Play className="size-3.5" />}{playing ? 'Pause' : 'Replay'}</Button>
        <button aria-label="Next event" onClick={() => { setPlaying(false); setI(Math.min(events.length - 1, i + 1)); }} className="text-fg-3 hover:text-fg"><ChevronRight className="size-5" /></button>
        <span className="text-[12px] text-fg-2 ml-auto">{i + 1} / {events.length}</span>
      </div>
      <svg viewBox={`0 0 ${Math.max(events.length - 1, 1) * 20 + 10} 60`} className="w-full h-16 mb-3" preserveAspectRatio="none" role="img" aria-label="Reachable devices over the timeline">
        <polyline fill="none" stroke="#34d3f5" strokeWidth={1.5} vectorEffect="non-scaling-stroke" points={series.map((v, k) => `${5 + k * 20},${55 - (v / max) * 48}`).join(' ')} />
        <line x1={5 + i * 20} x2={5 + i * 20} y1={0} y2={60} stroke="#e6edf5" strokeOpacity={0.5} vectorEffect="non-scaling-stroke" />
      </svg>
      <div className="text-[11px] text-fg-3 -mt-2 mb-3">Reachable devices after each event</div>
      <div className="rounded-lg border border-signal/30 bg-signal/5 p-3 mb-3">
        <div className="flex items-center gap-2"><Tag tone={KIND_TONE[cur.kind] ?? 'fg-3'}>{KIND_LABEL[cur.kind] ?? cur.kind}</Tag><span className="text-[11.5px] text-fg-3">+{(cur.t / 1000).toFixed(1)} s</span></div>
        <div className="font-medium mt-1.5">{cur.title}</div>
        <div className="text-[12.5px] text-fg-2 mt-1">{cur.detail}</div>
      </div>
      <ol className="max-h-[420px] overflow-y-auto space-y-0.5 pr-1">
        {events.map((e, k) => (
          <li key={e.seq}>
            <button onClick={() => { setPlaying(false); setI(k); }} className={clsx('w-full text-left grid grid-cols-[10px_1fr] gap-2 rounded px-2 py-1.5 text-[12.5px]', k === i ? 'bg-ink-3 text-fg' : k < i ? 'text-fg-2 hover:bg-ink-3/50' : 'text-fg-3 hover:bg-ink-3/50')}>
              <span className={clsx('mt-1.5 size-2 rounded-full', e.kind === 'compromise' ? 'bg-crit' : e.kind === 'intervention' ? 'bg-ok' : e.kind === 'change' ? 'bg-warn' : 'bg-signal')} />
              <span className="truncate">{e.title}</span>
            </button>
          </li>
        ))}
      </ol>
    </Panel>
  );
}
