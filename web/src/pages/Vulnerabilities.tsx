import { Fragment, useEffect, useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, ChevronRight, Search } from 'lucide-react';
import { useSentinel } from '../store';
import { useEngine } from '../lib/useEngine';
import type { VulnRow } from '../types';
import { Bar, Button, ErrorNote, Panel, Segmented, Spinner, Tag } from '../components/ui';
import { clsx, pct, severityTone } from '../lib/format';

type SortKey = 'priority' | 'cvss' | 'device' | 'criticality' | 'reach';
const BANDS = [
  { value: 'all', label: 'All', min: 0, max: 10 },
  { value: 'critical', label: 'Critical', min: 9, max: 10 },
  { value: 'high', label: 'High', min: 7, max: 8.9 },
  { value: 'medium', label: 'Medium', min: 4, max: 6.9 },
] as const;

const CONTRIB_LABEL: Record<string, string> = { cvss: 'CVSS severity', criticality: 'Asset criticality', reach: 'Reach from compromise', kev: 'Known exploited', exposure: 'Exposure' };

export function VulnerabilitiesPage() {
  const { run } = useSentinel();
  const [band, setBand] = useState<(typeof BANDS)[number]['value']>('all');
  const b = BANDS.find((x) => x.value === band)!;
  const { data, error, loading } = useEngine<{ records: VulnRow[]; indexHeight: number; indexSize: number; rangeVisited: number; weights: Record<string, number> }>(
    'vulnerabilities', { minCvss: b.min, maxCvss: b.max },
  );
  const [q, setQ] = useState(() => sessionStorage.getItem('sentinel.vulnFilter') ?? '');
  const [kevOnly, setKevOnly] = useState(false);
  const [reachableOnly, setReachableOnly] = useState(false);
  const [showPatched, setShowPatched] = useState(true);
  const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: 'priority', dir: -1 });
  const [open, setOpen] = useState<number | null>(null);

  useEffect(() => {
    const on = () => setQ(sessionStorage.getItem('sentinel.vulnFilter') ?? '');
    window.addEventListener('sentinel:vulnFilter', on);
    return () => { window.removeEventListener('sentinel:vulnFilter', on); sessionStorage.removeItem('sentinel.vulnFilter'); };
  }, []);

  const rows = useMemo(() => {
    if (!data) return [];
    const needle = q.trim().toLowerCase();
    const filtered = data.records.filter((r) =>
      (!kevOnly || r.kev) && (!reachableOnly || r.reachable) && (showPatched || !r.patched) &&
      (!needle || [r.id, r.name, r.product, r.device.id, r.device.name, r.technique].some((s) => s.toLowerCase().includes(needle))));
    const val = (r: VulnRow) => sort.key === 'device' ? r.device.id : sort.key === 'criticality' ? r.device.criticality : sort.key === 'reach' ? r.reach : r[sort.key];
    return [...filtered].sort((a, c) => {
      const x = val(a), y = val(c);
      const cmp = typeof x === 'string' ? x.localeCompare(y as string) : (x as number) - (y as number);
      return cmp * sort.dir || a.record - c.record;
    });
  }, [data, q, kevOnly, reachableOnly, showPatched, sort]);

  const th = (key: SortKey, label: string, right = false) => (
    <th className={clsx('font-normal pb-2 select-none', right && 'text-right')}>
      <button onClick={() => setSort((s) => ({ key, dir: s.key === key ? (s.dir === 1 ? -1 : 1) : -1 }))} className={clsx('inline-flex items-center gap-1 hover:text-fg', sort.key === key && 'text-fg')}>
        {label}{sort.key === key && (sort.dir === 1 ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" />)}
      </button>
    </th>
  );

  return (
    <div className="p-5 lg:p-7 space-y-5 max-w-[1500px]">
      <div>
        <h1 className="display text-[28px]">Vulnerability intelligence</h1>
        <p className="text-fg-2 mt-1 max-w-[80ch]">
          Every open weakness, ranked by a transparent priority that combines severity with where the device sits relative to the simulated compromise. CVE identifiers and CVSS v3.x scores are real (NVD); their presence on these devices is simulated. EPSS values are illustrative.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 h-9 rounded-md bg-ink-1 border border-line px-2.5 focus-within:border-signal w-[280px]">
          <Search className="size-4 text-fg-3" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by CVE, device, product" aria-label="Filter vulnerabilities" className="bg-transparent outline-none text-[13px] flex-1 min-w-0" />
        </div>
        <Segmented value={band} onChange={setBand} options={BANDS.map((x) => ({ value: x.value, label: x.label }))} />
        <label className="flex items-center gap-1.5 text-[13px] text-fg-2"><input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} className="accent-[#34d3f5]" />Known exploited only</label>
        <label className="flex items-center gap-1.5 text-[13px] text-fg-2"><input type="checkbox" checked={reachableOnly} onChange={(e) => setReachableOnly(e.target.checked)} className="accent-[#34d3f5]" />Reachable from compromise</label>
        <label className="flex items-center gap-1.5 text-[13px] text-fg-2"><input type="checkbox" checked={showPatched} onChange={(e) => setShowPatched(e.target.checked)} className="accent-[#34d3f5]" />Show patched</label>
      </div>

      {error && <ErrorNote>{error}</ErrorNote>}
      <Panel
        title={`${rows.length} record${rows.length === 1 ? '' : 's'}`}
        aside={data && `Severity band served by an AVL range query: ${data.rangeVisited} keys visited, tree height ${data.indexHeight} for ${data.indexSize} open records`}
        pad={false}
      >
        {!data && loading ? <div className="p-4"><Spinner label="Loading vulnerability index" /></div> : (
          <div className="overflow-x-auto">
            <table className="w-full text-[13px] min-w-[880px]">
              <thead>
                <tr className="text-fg-3 text-xs text-left">
                  <th className="w-8" />
                  {th('cvss', 'CVSS')}
                  <th className="font-normal pb-2">Vulnerability</th>
                  {th('device', 'Device')}
                  {th('criticality', 'Criticality', true)}
                  <th className="font-normal pb-2 text-right">Exposure</th>
                  {th('reach', 'Reach', true)}
                  {th('priority', 'Priority', true)}
                  <th className="font-normal pb-2 pr-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <Fragment key={r.record}>
                    <tr className={clsx('border-t hairline hover:bg-ink-3/50', r.patched && 'opacity-55')}>
                      <td className="pl-3">
                        <button aria-label="Show score breakdown" onClick={() => setOpen(open === r.record ? null : r.record)} className="text-fg-3 hover:text-fg">
                          <ChevronRight className={clsx('size-4 transition-transform', open === r.record && 'rotate-90')} />
                        </button>
                      </td>
                      <td className="py-2"><Tag tone={r.patched ? 'ok' : severityTone(r.cvss)}>{r.cvss.toFixed(1)}</Tag></td>
                      <td className="py-2 pr-3">
                        <div className="mono text-fg">{r.id}</div>
                        <div className="text-[12px] text-fg-3">{r.name}{r.synthetic && ', analyst-rated configuration weakness'}</div>
                      </td>
                      <td className="py-2"><div className="mono">{r.device.id}</div><div className="text-[12px] text-fg-3">{r.device.name}</div></td>
                      <td className="py-2 text-right">{r.device.criticality}/5</td>
                      <td className="py-2 text-right text-fg-2">{r.exposure >= 0.9 ? 'Internet' : r.exposure.toFixed(1)}</td>
                      <td className={clsx('py-2 text-right', r.reachable ? 'text-signal' : 'text-fg-3')}>{r.reachable ? pct(r.reach) : '–'}</td>
                      <td className="py-2 text-right">
                        <div className="flex items-center justify-end gap-2">
                          <Bar value={r.priority} tone={r.priority >= 70 ? 'crit' : r.priority >= 50 ? 'warn' : 'ok'} className="w-14" />
                          <span className="w-9">{r.patched ? '–' : r.priority.toFixed(1)}</span>
                        </div>
                      </td>
                      <td className="py-2 pr-4 text-right">
                        {r.patched ? <span className="text-ok text-[12px]">Patched</span> : (
                          <Button size="sm" onClick={() => run('intervene', { type: 'patch', vuln: r.id, device: r.device.id }, { mutates: true, success: `${r.id} patched on ${r.device.id}. Paths recalculated.` })}>Patch</Button>
                        )}
                      </td>
                    </tr>
                    {open === r.record && (
                      <tr className="bg-ink-1">
                        <td />
                        <td colSpan={8} className="py-3 pr-4">
                          <div className="grid md:grid-cols-[1fr_1fr] gap-5">
                            <div className="space-y-1.5 text-[12.5px]">
                              <p className="text-fg-2">{r.summary}</p>
                              <div className="flex flex-wrap gap-1.5">
                                {r.kev && <Tag tone="crit">CISA KEV</Tag>}
                                <Tag>{r.product}</Tag>
                                <Tag>Exploitable over {r.service}</Tag>
                                <Tag>{r.technique}</Tag>
                                {!r.synthetic && <Tag>EPSS {(r.epss * 100).toFixed(0)}% (illustrative)</Tag>}
                              </div>
                            </div>
                            <div className="space-y-1.5">
                              {Object.entries(r.contributions).map(([k, v]) => (
                                <div key={k} className="grid grid-cols-[150px_1fr_40px] gap-2 items-center text-[12px]">
                                  <span className="text-fg-2">{CONTRIB_LABEL[k]}</span>
                                  <Bar value={v} max={100 * (data?.weights[k] ?? 1)} />
                                  <span className="text-right mono">{v.toFixed(1)}</span>
                                </div>
                              ))}
                              <div className="text-[11.5px] text-fg-3">Priority = sum of the contributions (weights 0.40, 0.20, 0.20, 0.10, 0.10).</div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
            {rows.length === 0 && (
              <div className="p-6 text-fg-2 text-[13px]">
                No records match these filters. <Button size="sm" tone="ghost" onClick={() => { setQ(''); setKevOnly(false); setReachableOnly(false); setBand('all'); }}>Clear filters</Button>
              </div>
            )}
          </div>
        )}
      </Panel>
    </div>
  );
}
