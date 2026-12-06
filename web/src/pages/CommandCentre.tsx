import { useMemo } from 'react';
import { ArrowUpRight, Play } from 'lucide-react';
import { useSentinel, navigate } from '../store';
import { useEngine } from '../lib/useEngine';
import type { Blast } from '../types';
import { Bar, Button, Panel, Stat, Tag } from '../components/ui';
import { NetworkCanvas, CanvasLegend, type NodeOverlay } from '../components/NetworkCanvas';
import { actionTone, clsx, pct, SEGMENT_SHORT } from '../lib/format';

function HealthDial({ value }: { value: number }) {
  const r = 58, c = 2 * Math.PI * r, arc = 0.75;
  const frac = Math.max(0, Math.min(1, value / 100));
  const tone = value >= 70 ? '#3ddc97' : value >= 45 ? '#f2b544' : '#ff5b61';
  return (
    <svg viewBox="0 0 150 130" className="w-[170px]" role="img" aria-label={`Network health ${value} out of 100`}>
      <g transform="rotate(135 75 75)">
        <circle cx="75" cy="75" r={r} fill="none" stroke="#1c2633" strokeWidth="10" strokeDasharray={`${c * arc} ${c}`} strokeLinecap="round" />
        <circle cx="75" cy="75" r={r} fill="none" stroke={tone} strokeWidth="10" strokeDasharray={`${c * arc * frac} ${c}`} strokeLinecap="round" style={{ transition: 'stroke-dasharray .6s' }} />
      </g>
      <text x="75" y="80" textAnchor="middle" fontSize="34" fontWeight="650" fill="#e6edf5" style={{ fontStretch: '118%' }}>{Math.round(value)}</text>
      <text x="75" y="100" textAnchor="middle" fontSize="10.5" fill="#6b7a8d">of 100</text>
    </svg>
  );
}

export function CommandCentre() {
  const { overview, topology, scenarios, run, setInvestigation, select } = useSentinel();
  const blast = useEngine<Blast>('blastRadius');

  const overlay = useMemo(() => {
    const o: Record<string, NodeOverlay> = {};
    blast.data?.layers.forEach((layer, h) => layer.forEach((d) => { o[d.id] = { ring: h, probability: d.probability }; }));
    return o;
  }, [blast.data]);

  if (!overview || !topology) return null;
  const scenario = scenarios.find((s) => s.id === overview.scenario);
  const m = overview.metrics;
  const v = overview.vulnerabilities;
  const dist = overview.riskDistribution;
  const totalRisk = dist.Act + dist.Attend + dist.Track || 1;

  const investigate = async () => {
    const r = await run('investigate', {}, { mutates: true, success: 'Investigation complete' });
    if (r) { setInvestigation(r as never); navigate('investigate'); }
  };

  return (
    <div className="p-5 lg:p-7 space-y-5 max-w-[1500px]">
      {/* Situation header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-3xl">
          <div className="text-[12.5px] text-fg-3">Northwind Logistics, synthetic enterprise network</div>
          <h1 className="display text-[30px] leading-tight mt-1">{scenario ? scenario.title : 'Command centre'}</h1>
          {scenario && <p className="text-fg-2 mt-1.5 max-w-[68ch]">{scenario.summary}</p>}
        </div>
        <div className="flex gap-2">
          <Button onClick={() => navigate('topology')}>Open topology</Button>
          {overview.compromised.length > 0 && (
            <Button tone="primary" onClick={investigate}><Play className="size-4" />Run investigation</Button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_360px] gap-5">
        <div className="space-y-5 min-w-0">
          {/* Key figures */}
          <div className="panel p-5 grid grid-cols-[auto_1fr] gap-6 items-center">
            <div className="flex flex-col items-center">
              <HealthDial value={overview.health} />
              <div className="text-[12.5px] text-fg-2 -mt-3">Network health</div>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-3 gap-x-6 gap-y-5">
              <Stat label="Connected devices" value={overview.devices} sub={`${overview.connections} directed connections`} onClick={() => navigate('topology')} />
              <Stat label="Crown-jewel assets" value={overview.crownJewels} sub={`${m.criticalExposed} potentially exposed`} tone={m.criticalExposed ? 'warn' : undefined} />
              <Stat label="Simulated compromise" value={overview.compromised.length} tone={overview.compromised.length ? 'crit' : 'ok'}
                sub={overview.compromised.map((c) => c.id).join(', ') || 'None marked'} />
              <Stat label="Vulnerabilities to investigate" value={v.requiringInvestigation} sub={`on reachable systems, ${v.open} open in total`} tone={v.requiringInvestigation ? 'warn' : undefined} onClick={() => navigate('vulns')} />
              <Stat label="Investigation" value={overview.investigationActive ? 'Active' : 'Idle'} sub={`${overview.eventCount} timeline events, ${overview.interventions} interventions`} tone={overview.investigationActive ? 'signal' : undefined} onClick={() => navigate('investigate')} />
              <Stat label="Exposure index" value={m.exposureIndex.toFixed(1)} sub={`External exposure ${overview.externalExposure.toFixed(1)}`} />
            </div>
            <p className="col-span-2 text-[11.5px] text-fg-3 border-t hairline pt-3">
              Health = {overview.healthFormula}. Each exposure index is the criticality-weighted sum of most-probable-path likelihoods, scaled to 0 to 100.
            </p>
          </div>

          {/* Blast radius map */}
          <Panel
            title={m.reachable ? `Potential blast radius: ${m.reachable} devices across ${m.segmentsAffected} segments` : 'Network map'}
            aside={<button className="flex items-center gap-1 hover:text-fg" onClick={() => navigate('topology')}>Explore<ArrowUpRight className="size-3.5" /></button>}
            pad={false}
          >
            <NetworkCanvas
              topology={topology}
              overlay={overlay}
              dimUnmarked={!!m.reachable}
              interactive={false}
              compact
              className="h-[340px] rounded-b-[10px]"
            />
            <div className="px-4 py-3 border-t hairline"><CanvasLegend /></div>
          </Panel>

          <div className="grid md:grid-cols-2 gap-5">
            <Panel title="Exposure by segment">
              <table className="w-full text-[13px]">
                <thead>
                  <tr className="text-fg-3 text-xs text-left">
                    <th className="font-normal pb-2">Segment</th>
                    <th className="font-normal pb-2 text-right">Devices</th>
                    <th className="font-normal pb-2 text-right">Reachable</th>
                    <th className="font-normal pb-2 pl-4 w-[38%]">Average risk</th>
                  </tr>
                </thead>
                <tbody>
                  {overview.segmentSummary.map((s) => (
                    <tr key={s.key} className="border-t hairline">
                      <td className="py-1.5">{SEGMENT_SHORT[s.key] ?? s.name}</td>
                      <td className="py-1.5 text-right text-fg-2">{s.devices}</td>
                      <td className={clsx('py-1.5 text-right', s.reachable ? 'text-signal' : 'text-fg-3')}>{s.reachable || '–'}</td>
                      <td className="py-1.5 pl-4">
                        <div className="flex items-center gap-2">
                          <Bar value={s.avgRisk} tone={s.avgRisk >= 65 ? 'crit' : s.avgRisk >= 40 ? 'warn' : 'ok'} className="flex-1" />
                          <span className="w-8 text-right text-fg-2">{s.avgRisk.toFixed(0)}</span>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Panel>
            <Panel title="Open vulnerabilities">
              <div className="space-y-2.5">
                {([
                  ['Critical, CVSS 9.0 to 10', v.critical, 'crit'],
                  ['High, CVSS 7.0 to 8.9', v.high, 'warn'],
                  ['Medium, CVSS 4.0 to 6.9', v.medium, 'link'],
                  ['Low', v.low, 'fg-3'],
                ] as const).map(([label, n, tone]) => (
                  <div key={label} className="grid grid-cols-[1fr_auto] gap-x-3 gap-y-1 items-center">
                    <span className="text-[13px] text-fg-2">{label}</span>
                    <span className="text-[13px]">{n}</span>
                    <Bar value={n} max={Math.max(1, v.open)} tone={tone} className="col-span-2" />
                  </div>
                ))}
              </div>
              <div className="mt-4 flex flex-wrap gap-2 text-[12.5px] text-fg-2">
                <Tag tone="crit">{v.kev} on CISA KEV</Tag>
                <Tag>{v.patched} patched</Tag>
                <button className="text-signal hover:underline ml-auto" onClick={() => navigate('vulns')}>Open vulnerability intelligence</button>
              </div>
            </Panel>
          </div>
        </div>

        {/* Right column */}
        <div className="space-y-5 min-w-0">
          <Panel title="Risk index" aside="AVL tree, in-order">
            <div className="flex h-2 rounded-full overflow-hidden mb-2">
              <div className="bg-crit" style={{ width: `${(dist.Act / totalRisk) * 100}%` }} />
              <div className="bg-warn" style={{ width: `${(dist.Attend / totalRisk) * 100}%` }} />
              <div className="bg-ok/70" style={{ width: `${(dist.Track / totalRisk) * 100}%` }} />
            </div>
            <div className="flex gap-4 text-[12px] text-fg-2 mb-3">
              <span><span className="text-crit">{dist.Act}</span> act</span>
              <span><span className="text-warn">{dist.Attend}</span> attend</span>
              <span><span className="text-ok">{dist.Track}</span> track</span>
            </div>
            <ol className="space-y-1">
              {overview.topRisks.map((d, i) => (
                <li key={d.id}>
                  <button
                    onClick={() => { select(d.id); navigate('topology'); }}
                    className="w-full grid grid-cols-[18px_1fr_auto] gap-2 items-center rounded px-1.5 py-1 hover:bg-ink-3 text-left"
                  >
                    <span className="text-fg-3 text-xs">{i + 1}</span>
                    <span className="min-w-0">
                      <span className="block truncate text-[13px]">{d.name}</span>
                      <span className="block mono text-[11px] text-fg-3">{d.id}</span>
                    </span>
                    <Tag tone={actionTone(d.score >= 65 ? 'Act' : d.score >= 40 ? 'Attend' : 'Track')}>{d.score.toFixed(1)}</Tag>
                  </button>
                </li>
              ))}
            </ol>
          </Panel>

          <Panel title="Recent activity" aside={<button className="hover:text-fg" onClick={() => navigate('reports')}>Timeline</button>}>
            <ol className="space-y-2.5">
              {overview.recentEvents.map((e) => (
                <li key={e.seq} className="grid grid-cols-[8px_1fr] gap-2.5">
                  <span className={clsx('mt-1.5 size-2 rounded-full', e.kind === 'compromise' ? 'bg-crit' : e.kind === 'intervention' ? 'bg-ok' : 'bg-signal')} />
                  <span className="text-[13px] text-fg-2 leading-snug">{e.title}</span>
                </li>
              ))}
            </ol>
          </Panel>

          <Panel title="Demonstration scenarios">
            <div className="space-y-3">
              {scenarios.map((s) => (
                <div key={s.id} className={clsx('rounded-lg border p-3', s.id === overview.scenario ? 'border-signal/40 bg-signal/5' : 'border-line-soft')}>
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-medium text-[13.5px]">{s.id}. {s.title}</div>
                    {s.id === overview.scenario ? <Tag tone="signal">Loaded</Tag> : (
                      <Button size="sm" onClick={async () => {
                        const r = await run('loadScenario', { id: s.id }, { mutates: true, success: `Scenario ${s.id} loaded` });
                        if (r) setInvestigation(null);
                      }}>Load</Button>
                    )}
                  </div>
                  <p className="text-[12.5px] text-fg-2 mt-1">{s.question}</p>
                </div>
              ))}
            </div>
          </Panel>
          {m.reachable > 0 && (
            <div className="text-[11.5px] text-fg-3 px-1">
              Most probable route to a crown jewel succeeds with an estimated {pct(m.cheapestProbability)} likelihood under the modelled assumptions.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
