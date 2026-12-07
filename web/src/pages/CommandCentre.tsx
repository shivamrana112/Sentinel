import { useMemo } from 'react';
import { ArrowUpRight, ChevronRight, Play } from 'lucide-react';
import { useSentinel, navigate } from '../store';
import { useEngine } from '../lib/useEngine';
import type { Blast } from '../types';
import { Bar, Button, Nowrap, PageHeader, Panel, Stat, Tag } from '../components/ui';
import { NetworkCanvas, CanvasLegend, type NodeOverlay } from '../components/NetworkCanvas';
import { actionTone, clsx, pct, SEGMENT_SHORT } from '../lib/format';
import { LIGHT } from '../lib/palette';

function HealthDial({ value }: { value: number }) {
  const r = 58, c = 2 * Math.PI * r, arc = 0.75;
  const frac = Math.max(0, Math.min(1, value / 100));
  const tone = value >= 70 ? LIGHT.teal : value >= 45 ? LIGHT.amber : LIGHT.danger;
  return (
    <svg viewBox="0 0 150 130" className="w-[170px]" role="img" aria-label={`Network health ${value} out of 100`}>
      <g transform="rotate(135 75 75)">
        <circle cx="75" cy="75" r={r} fill="none" stroke={LIGHT.hairline} strokeWidth="6" strokeDasharray={`${c * arc} ${c}`} strokeLinecap="round" />
        <circle cx="75" cy="75" r={r} fill="none" stroke={tone} strokeWidth="6" strokeDasharray={`${c * arc * frac} ${c}`} strokeLinecap="round" style={{ transition: 'stroke-dasharray .6s' }} />
      </g>
      <text x="75" y="84" textAnchor="middle" fontSize="40" fontWeight="500" fill={LIGHT.headline} fontFamily="Newsreader Variable, Georgia, serif">{Math.round(value)}</text>
      <text x="75" y="102" textAnchor="middle" fontSize="10.5" fill={LIGHT.muted}>of 100</text>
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

  // Headline sentences use only values the engine returned in the overview.
  const comp = overview.compromised;
  const who = comp.length === 1 ? <>A foothold on <Nowrap>{comp[0].id}</Nowrap></> : `${comp.length} compromised devices`;
  const headline = comp.length === 0
    ? 'No device is marked as compromised.'
    : m.reachable > 0
      ? <>{who} could reach {m.reachable} device{m.reachable === 1 ? '' : 's'}.</>
      : <>Nothing is reachable from {comp.length === 1 ? <Nowrap>{comp[0].id}</Nowrap> : 'the compromised devices'}.</>;
  const metricLine = comp.length === 0
    ? `${overview.devices} devices and ${overview.connections} connections modelled. Exposure index ${m.exposureIndex.toFixed(1)}.`
    : `${m.criticalExposed} of ${overview.crownJewels} crown jewels exposed across ${m.segmentsAffected} segment${m.segmentsAffected === 1 ? '' : 's'}${m.criticalExposed > 0 ? `. The most probable route to one has an estimated ${pct(m.cheapestProbability)} likelihood.` : '.'}`;

  return (
    <div className="px-5 py-8 lg:px-10 lg:py-10 space-y-8 max-w-[1440px]">
      <PageHeader
        context={<>Northwind Logistics, synthetic enterprise network{scenario && <>. Scenario {scenario.id}: {scenario.title}</>}</>}
        title={headline}
        metric={metricLine}
        actions={
          <>
            <Button tone={overview.compromised.length > 0 ? 'default' : 'primary'} onClick={() => navigate('topology')}>Open topology</Button>
            {overview.compromised.length > 0 && (
              <Button tone="primary" onClick={investigate}><Play className="size-4" />Run investigation</Button>
            )}
          </>
        }
      >
        {scenario?.summary}
      </PageHeader>

      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_360px] gap-6">
        <div className="space-y-6 min-w-0">
          {/* Key figures */}
          <div className="panel p-6 grid grid-cols-[auto_1fr] gap-x-8 gap-y-6 items-center">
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
            <p className="col-span-2 text-[12px] text-fg-3 border-t hairline pt-4">
              Health = {overview.healthFormula}. Each exposure index is the criticality-weighted sum of most-probable-path likelihoods, scaled to 0 to 100.
            </p>
          </div>

          {/* Blast radius map */}
          <Panel
            title={m.reachable ? `Potential blast radius: ${m.reachable} devices across ${m.segmentsAffected} segments` : 'Network map'}
            aside={<button className="flex items-center gap-1 hover:text-fg" onClick={() => navigate('topology')}>Explore<ArrowUpRight className="size-3.5" /></button>}
            pad={false}
          >
            <div className="px-5">
              <NetworkCanvas
                topology={topology}
                overlay={overlay}
                dimUnmarked={!!m.reachable}
                interactive={false}
                compact
                className="h-[360px] rounded-[12px]"
              />
            </div>
            <div className="px-5 py-4"><CanvasLegend /></div>
          </Panel>

          <div className="grid md:grid-cols-2 gap-6">
            <Panel title="Exposure by segment">
              <table className="w-full text-[13px]">
                <thead>
                  <tr className="text-fg-3 text-[12px] text-left">
                    <th className="font-medium pb-2">Segment</th>
                    <th className="font-medium pb-2 text-right">Devices</th>
                    <th className="font-medium pb-2 text-right">Reachable</th>
                    <th className="font-medium pb-2 pl-4 w-[38%]">Average risk</th>
                  </tr>
                </thead>
                <tbody>
                  {overview.segmentSummary.map((s) => (
                    <tr key={s.key} className="border-t hairline">
                      <td className="py-2">{SEGMENT_SHORT[s.key] ?? s.name}</td>
                      <td className="py-2 text-right mono text-fg-2">{s.devices}</td>
                      <td className={clsx('py-2 text-right mono', s.reachable ? 'text-crit font-medium' : 'text-fg-3')}>{s.reachable || '–'}</td>
                      <td className="py-2 pl-4">
                        <div className="flex items-center gap-2">
                          <Bar value={s.avgRisk} tone={s.avgRisk >= 65 ? 'crit' : s.avgRisk >= 40 ? 'warn' : 'track'} className="flex-1" />
                          <span className="w-8 text-right mono text-fg-2">{s.avgRisk.toFixed(0)}</span>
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
                  <div key={label} className="grid grid-cols-[1fr_auto] gap-x-3 gap-y-1.5 items-center">
                    <span className="text-[13px] text-fg-2">{label}</span>
                    <span className="text-[13px] mono">{n}</span>
                    <Bar value={n} max={Math.max(1, v.open)} tone={tone} className="col-span-2" />
                  </div>
                ))}
              </div>
              <div className="mt-4 flex flex-wrap gap-2 text-[12.5px] text-fg-2">
                <Tag tone="crit">{v.kev} on CISA KEV</Tag>
                <Tag>{v.patched} patched</Tag>
                <button className="text-primary font-medium hover:underline underline-offset-2 ml-auto inline-flex items-center gap-0.5" onClick={() => navigate('vulns')}>Open vulnerability intelligence<ChevronRight className="size-3.5" /></button>
              </div>
            </Panel>
          </div>
        </div>

        {/* Right column */}
        <div className="space-y-6 min-w-0">
          <Panel title="Risk index" aside="AVL tree, in-order">
            <div className="flex h-1.5 rounded-full overflow-hidden mb-2.5 gap-0.5">
              <div className="bg-danger rounded-full" style={{ width: `${(dist.Act / totalRisk) * 100}%` }} />
              <div className="bg-amber rounded-full" style={{ width: `${(dist.Attend / totalRisk) * 100}%` }} />
              <div className="bg-track rounded-full" style={{ width: `${(dist.Track / totalRisk) * 100}%` }} />
            </div>
            <div className="flex gap-4 text-[12px] text-fg-2 mb-3">
              <span className="flex items-center gap-1.5"><span aria-hidden className="size-1.5 rounded-full bg-danger" /><span className="mono text-crit">{dist.Act}</span> act</span>
              <span className="flex items-center gap-1.5"><span aria-hidden className="size-1.5 rounded-full bg-amber" /><span className="mono text-warn">{dist.Attend}</span> attend</span>
              <span className="flex items-center gap-1.5"><span aria-hidden className="size-1.5 rounded-full bg-track" /><span className="mono text-track-text">{dist.Track}</span> track</span>
            </div>
            <ol className="space-y-1">
              {overview.topRisks.map((d, i) => (
                <li key={d.id}>
                  <button
                    onClick={() => { select(d.id); navigate('topology'); }}
                    className="group w-full grid grid-cols-[18px_1fr_auto_14px] gap-2 items-center rounded-md px-1.5 py-1.5 hover:bg-tint text-left"
                  >
                    <span className="text-fg-3 text-xs mono">{i + 1}</span>
                    <span className="min-w-0">
                      <span className="block truncate text-[13px]">{d.name}</span>
                      <span className="block mono text-[11px] text-fg-3">{d.id}</span>
                    </span>
                    <Tag tone={actionTone(d.score >= 65 ? 'Act' : d.score >= 40 ? 'Attend' : 'Track')} className="mono">{d.score.toFixed(1)}</Tag>
                    <ChevronRight aria-hidden className="size-3.5 text-subtle group-hover:text-fg-2" />
                  </button>
                </li>
              ))}
            </ol>
          </Panel>

          <Panel title="Recent activity" aside={<button className="hover:text-fg" onClick={() => navigate('reports')}>Timeline</button>}>
            <ol className="space-y-2.5">
              {overview.recentEvents.map((e) => (
                <li key={e.seq} className="grid grid-cols-[8px_1fr] gap-2.5">
                  <span className={clsx('mt-1.5 size-2 rounded-full', e.kind === 'compromise' ? 'bg-danger' : e.kind === 'intervention' ? 'bg-teal' : 'bg-info')} />
                  <span className="text-[13px] text-fg-2 leading-snug">{e.title}</span>
                </li>
              ))}
            </ol>
          </Panel>

          <Panel title="Demonstration scenarios">
            <div className="space-y-3">
              {scenarios.map((s) => (
                <div key={s.id} className={clsx('rounded-[10px] border p-3.5', s.id === overview.scenario ? 'border-teal/40 bg-raised' : 'border-hairline')}>
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-medium text-[13.5px] text-headline">{s.id}. {s.title}</div>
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
            <div className="text-[12px] text-fg-3 px-1 leading-relaxed">
              Most probable route to a crown jewel succeeds with an estimated {pct(m.cheapestProbability)} likelihood under the modelled assumptions.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
