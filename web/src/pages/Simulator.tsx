import { useMemo, useState } from 'react';
import { RotateCcw, Undo2, Wand2 } from 'lucide-react';
import { useSentinel, navigate } from '../store';
import { useEngine } from '../lib/useEngine';
import type { Blast, ChokePoints, Metrics, SimulatorState } from '../types';
import { Button, Empty, Field, PageHeader, Panel, Select, Spinner, Tag } from '../components/ui';
import { NetworkCanvas, type NodeOverlay } from '../components/NetworkCanvas';
import { clsx, pct } from '../lib/format';

type Kind = 'patch' | 'isolate' | 'blockProtocol' | 'addFirewall' | 'harden' | 'disableConnection' | 'setCriticality';
const KINDS: { value: Kind; label: string; help: string }[] = [
  { value: 'patch', label: 'Patch a vulnerability', help: 'Marks the CVE as fixed on one device or fleet-wide. Edges into those devices lose the likelihood boost the vulnerability gave them.' },
  { value: 'isolate', label: 'Isolate a device', help: 'Disables every connection into and out of the device, as network quarantine would.' },
  { value: 'blockProtocol', label: 'Add a firewall rule', help: 'Disables every connection using a protocol between two segments.' },
  { value: 'addFirewall', label: 'Add a segmentation firewall', help: 'Inserts a new firewall vertex for a segment. RDP, SMB and WinRM from other segments are blocked; other inbound traffic is inspected (likelihood × 0.6).' },
  { value: 'harden', label: 'Enforce MFA and EDR', help: 'Halves the likelihood of every hop into the device.' },
  { value: 'disableConnection', label: 'Disable one connection', help: 'Removes one directed edge from traversal.' },
  { value: 'setCriticality', label: 'Change asset criticality', help: 'Changes the asset value used by risk scoring and crown-jewel detection (criticality 5).' },
];

function Delta({ label, before, after, lowerIsBetter = true, format = (v: number) => String(v) }: {
  label: string; before: number; after: number; lowerIsBetter?: boolean; format?: (v: number) => string;
}) {
  const diff = after - before;
  const good = lowerIsBetter ? diff < 0 : diff > 0;
  const max = Math.max(before, after, 1e-9);
  return (
    <div className="space-y-1.5">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-[12.5px] text-fg-2">{label}</span>
        <span className={clsx('text-[12px]', diff !== 0 && 'mono', diff === 0 ? 'text-fg-3' : good ? 'text-ok' : 'text-crit')}>
          {diff === 0 ? 'no change' : `${diff > 0 ? '+' : ''}${format(diff)}`}
        </span>
      </div>
      <div className="flex items-center gap-2 text-[11px] text-fg-3">
        <span className="w-14">Baseline</span>
        <div className="flex-1 h-1.5 rounded-full bg-hairline overflow-hidden"><div className="h-full rounded-full bg-subtle/70" style={{ width: `${(before / max) * 100}%` }} /></div>
        <span className="w-12 text-right mono text-fg-2">{format(before)}</span>
      </div>
      <div className="flex items-center gap-2 text-[11px] text-fg-3">
        <span className="w-14">Now</span>
        <div className="flex-1 h-1.5 rounded-full bg-hairline overflow-hidden"><div className={clsx('h-full rounded-full transition-[width] duration-500 ease-out', good || diff === 0 ? 'bg-teal' : 'bg-danger')} style={{ width: `${(after / max) * 100}%` }} /></div>
        <span className="w-12 text-right mono text-headline">{format(after)}</span>
      </div>
    </div>
  );
}

export function SimulatorPage() {
  const { topology, run, toast } = useSentinel();
  const sim = useEngine<SimulatorState>('simulator');
  const choke = useEngine<ChokePoints>('chokePoints');
  const blast = useEngine<Blast>('blastRadius');
  const [kind, setKind] = useState<Kind>('patch');
  const [form, setForm] = useState<Record<string, string>>({ vuln: 'CVE-2017-0144', device: '', fromSegment: 'CORP', toSegment: 'SRV', protocol: 'SMB', segment: 'DATA', from: '', to: '', value: '5' });
  const set = (k: string) => (v: string) => setForm((f) => ({ ...f, [k]: v }));

  const overlay = useMemo(() => {
    const o: Record<string, NodeOverlay> = {};
    blast.data?.layers.forEach((layer, h) => layer.forEach((d) => { o[d.id] = { ring: h, probability: d.probability }; }));
    return o;
  }, [blast.data]);

  if (!topology) return null;
  const devices = topology.devices;

  const apply = async (args: Record<string, unknown>) => {
    const r = await run<{ label: string; before: Metrics; after: Metrics }>('intervene', args, { mutates: true });
    if (r) {
      const d = r.after.reachable - r.before.reachable;
      toast('ok', `${r.label}. Reachable devices ${r.before.reachable} → ${r.after.reachable}${d ? '' : ' (no change)'}, paths ${r.before.pathsToCrownJewels} → ${r.after.pathsToCrownJewels}.`);
    }
  };

  const submit = () => {
    const a: Record<string, unknown> = { type: kind };
    if (kind === 'patch') { a.vuln = form.vuln; if (form.device) a.device = form.device; }
    if (kind === 'isolate' || kind === 'harden') a.device = form.device || devices[1].id;
    if (kind === 'setCriticality') { a.device = form.device || devices[1].id; a.value = +form.value; }
    if (kind === 'blockProtocol') { a.fromSegment = form.fromSegment === 'any' ? '' : form.fromSegment; a.toSegment = form.toSegment === 'any' ? '' : form.toSegment; a.protocol = form.protocol; }
    if (kind === 'addFirewall') a.segment = form.segment;
    if (kind === 'disableConnection') { a.from = form.from; a.to = form.to; }
    apply(a);
  };

  const s = sim.data;
  const hasCompromise = (s?.compromised.length ?? 0) > 0;
  const catalogue = ['CVE-2021-44228', 'CVE-2020-1472', 'CVE-2024-3400', 'CVE-2019-0708', 'CVE-2019-19781', 'CVE-2018-13379', 'CVE-2021-26855', 'CVE-2023-34362', 'CVE-2022-26134', 'CVE-2022-22965', 'CVE-2017-0144', 'CVE-2021-34527', 'CVE-2024-6387', 'CVE-2023-4966', 'SNT-CFG-001', 'SNT-CFG-002', 'SNT-CFG-003', 'SNT-CFG-004', 'SNT-CFG-005', 'SNT-CFG-006'];
  const outgoing = topology.connections.filter((c) => c.from === (form.from || devices[0].id) && c.enabled);

  // Headline from the engine's baseline and current metrics only.
  const cmp = s && s.baseline && hasCompromise ? { b: s.baseline, c: s.current } : null;
  const title = !cmp
    ? 'Test a fix before you make it.'
    : cmp.c.exposureIndex < cmp.b.exposureIndex
      ? `Exposure index ${cmp.b.exposureIndex.toFixed(1)} → ${cmp.c.exposureIndex.toFixed(1)}.`
      : cmp.c.exposureIndex > cmp.b.exposureIndex
        ? `Exposure index rose from ${cmp.b.exposureIndex.toFixed(1)} to ${cmp.c.exposureIndex.toFixed(1)}.`
        : `Exposure index holds at ${cmp.c.exposureIndex.toFixed(1)}.`;
  const metric = cmp
    ? `Simple paths to crown jewels ${cmp.b.pathsToCrownJewels} → ${cmp.c.pathsToCrownJewels}; reachable devices ${cmp.b.reachable} → ${cmp.c.reachable}.`
    : undefined;

  return (
    <div className="px-5 py-8 lg:px-10 lg:py-10 space-y-8 max-w-[1440px]">
      <PageHeader
        context="What-if simulator"
        title={title}
        metric={metric}
        actions={
          <>
            <Button onClick={() => run('setBaseline', {}, { mutates: true, success: 'Baseline captured from the current network' })}>Set current as baseline</Button>
            <Button disabled={!s?.interventions.length} onClick={() => run('undo', {}, { mutates: true, success: 'Last intervention undone' })}><Undo2 className="size-4" />Undo</Button>
          </>
        }
      >
        Change the model and watch the graph algorithms respond. Every intervention is pushed onto an undo stack, and each metric below is recomputed by BFS, DFS path enumeration and Dijkstra after the change.
      </PageHeader>

      {!hasCompromise && s && (
        <Panel>
          <Empty title="Mark a device as compromised to measure exposure" action={<Button onClick={() => navigate('investigate')}>Go to investigation</Button>}>
            Interventions still apply, but exposure is measured from the simulated compromise, so the comparison needs one.
          </Empty>
        </Panel>
      )}

      <div className="grid xl:grid-cols-[360px_minmax(0,1fr)] gap-6">
        <div className="space-y-6">
          <Panel title="Apply an intervention">
            <div className="space-y-3">
              <Field label="Intervention">
                <Select value={kind} onChange={(v) => setKind(v as Kind)}>{KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}</Select>
              </Field>
              <p className="text-[12px] text-fg-3">{KINDS.find((k) => k.value === kind)?.help}</p>
              {kind === 'patch' && (
                <>
                  <Field label="Vulnerability"><Select value={form.vuln} onChange={set('vuln')}>{catalogue.map((c) => <option key={c}>{c}</option>)}</Select></Field>
                  <Field label="Device" hint="Leave as 'every device' to patch fleet-wide">
                    <Select value={form.device} onChange={set('device')}><option value="">Every device</option>{devices.map((d) => <option key={d.id}>{d.id}</option>)}</Select>
                  </Field>
                </>
              )}
              {(kind === 'isolate' || kind === 'harden' || kind === 'setCriticality') && (
                <Field label="Device"><Select value={form.device || devices[1].id} onChange={set('device')}>{devices.filter((d) => d.type !== 'internet').map((d) => <option key={d.id}>{d.id}</option>)}</Select></Field>
              )}
              {kind === 'setCriticality' && (
                <Field label="New criticality"><Select value={form.value} onChange={set('value')}>{[1, 2, 3, 4, 5].map((n) => <option key={n}>{n}</option>)}</Select></Field>
              )}
              {kind === 'blockProtocol' && (
                <div className="grid grid-cols-2 gap-3">
                  <Field label="From segment"><Select value={form.fromSegment} onChange={set('fromSegment')}><option value="any">Any</option>{topology.segments.map((x) => <option key={x.key} value={x.key}>{x.name}</option>)}</Select></Field>
                  <Field label="To segment"><Select value={form.toSegment} onChange={set('toSegment')}><option value="any">Any</option>{topology.segments.map((x) => <option key={x.key} value={x.key}>{x.name}</option>)}</Select></Field>
                  <Field label="Protocol"><Select value={form.protocol} onChange={set('protocol')}>{topology.protocols.map((p) => <option key={p.protocol}>{p.protocol}</option>)}</Select></Field>
                </div>
              )}
              {kind === 'addFirewall' && (
                <Field label="Protect segment"><Select value={form.segment} onChange={set('segment')}>{topology.segments.filter((x) => x.key !== 'INET').map((x) => <option key={x.key} value={x.key}>{x.name}</option>)}</Select></Field>
              )}
              {kind === 'disableConnection' && (
                <div className="grid grid-cols-2 gap-3">
                  <Field label="From"><Select value={form.from || devices[0].id} onChange={(v) => setForm((f) => ({ ...f, from: v, to: '' }))}>{devices.map((d) => <option key={d.id}>{d.id}</option>)}</Select></Field>
                  <Field label="To"><Select value={form.to || outgoing[0]?.to || ''} onChange={set('to')}>{outgoing.map((c) => <option key={c.id} value={c.to}>{c.to} ({c.protocol})</option>)}</Select></Field>
                </div>
              )}
              <Button tone="primary" className="w-full" onClick={() => {
                if (kind === 'disableConnection' && !form.to) setForm((f) => ({ ...f, from: f.from || devices[0].id, to: outgoing[0]?.to ?? '' }));
                if (kind === 'disableConnection' && !(form.to || outgoing[0])) return;
                if (kind === 'disableConnection') apply({ type: kind, from: form.from || devices[0].id, to: form.to || outgoing[0].to });
                else submit();
              }}>Apply intervention</Button>
            </div>
          </Panel>

          <Panel title="Intervention stack" aside={s ? `${s.interventions.length} applied` : undefined}>
            {!s ? <Spinner /> : s.interventions.length === 0 ? (
              <div className="text-[13px] text-fg-2">Nothing applied yet. Interventions appear here, newest on top, and undo pops them in reverse order.</div>
            ) : (
              <ol className="space-y-1.5">
                {s.interventions.map((iv, i) => (
                  <li key={i} className={clsx('rounded-[8px] border px-3 py-2 text-[12.5px]', i === 0 ? 'border-teal/40 bg-raised' : 'border-hairline')}>
                    {i === 0 && <span className="text-[11px] text-ok font-medium block">Top of stack</span>}
                    {iv.label}
                  </li>
                ))}
              </ol>
            )}
          </Panel>
        </div>

        <div className="space-y-6 min-w-0">
          {s && s.baseline && hasCompromise && (
            <Panel title="Exposure compared with the baseline" aside={<span className="flex items-center gap-1"><RotateCcw className="size-3.5" />recomputed after every change</span>}>
              <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-x-8 gap-y-5">
                <Delta label="Reachable devices" before={s.baseline.reachable} after={s.current.reachable} />
                <Delta label="Crown jewels exposed" before={s.baseline.criticalExposed} after={s.current.criticalExposed} />
                <Delta label="Simple paths to crown jewels" before={s.baseline.pathsToCrownJewels} after={s.current.pathsToCrownJewels} />
                <Delta label="Vulnerable reachable systems" before={s.baseline.vulnerableReachable} after={s.current.vulnerableReachable} />
                <Delta label="Exposure index" before={s.baseline.exposureIndex} after={s.current.exposureIndex} format={(v) => v.toFixed(1)} />
                <Delta label="Most probable route likelihood" before={s.baseline.cheapestProbability * 100} after={s.current.cheapestProbability * 100} format={(v) => `${v.toFixed(1)}%`} />
              </div>
            </Panel>
          )}

          <div className="grid lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-6">
            <Panel title="Crown-jewel likelihood" aside="Most probable path, baseline and now">
              {s && (
                <ul className="space-y-2.5">
                  {s.crownJewels.map((c) => (
                    <li key={c.id} className="text-[12.5px]">
                      <div className="flex justify-between"><span className="mono">{c.id}</span>
                        <span className="text-fg-2 mono">{pct(c.probabilityBaseline)} <span className="text-fg-3">→</span> <span className={c.probabilityNow < c.probabilityBaseline - 1e-6 ? 'text-ok' : c.probabilityNow > c.probabilityBaseline + 1e-6 ? 'text-crit' : 'text-fg'}>{pct(c.probabilityNow)}</span></span>
                      </div>
                      <div className="relative h-1.5 rounded-full bg-hairline mt-1.5">
                        <div className="absolute inset-y-0 left-0 rounded-full bg-subtle/60" style={{ width: `${c.probabilityBaseline * 100}%` }} />
                        <div className="absolute inset-y-0 left-0 rounded-full bg-teal transition-[width] duration-500 ease-out" style={{ width: `${c.probabilityNow * 100}%` }} />
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            <Panel title="Current blast radius" pad={false}>
              <div className="px-5 pb-5"><NetworkCanvas topology={topology} overlay={overlay} dimUnmarked={!!blast.data?.active} interactive={false} compact className="h-[300px] rounded-[12px]" /></div>
            </Panel>
          </div>

          <Panel title="Recommended interventions" aside={<span className="flex items-center gap-1"><Wand2 className="size-3.5" />measured, ranked with a min-heap</span>}>
            {!choke.data ? <Spinner label="Testing candidate fixes" /> : !choke.data.active ? (
              <div className="text-[13px] text-fg-2">Recommendations are measured against a simulated compromise. Mark a device as compromised first.</div>
            ) : (
              <div className="grid lg:grid-cols-3 gap-5">
                <div>
                  <h3 className="text-[13px] font-medium text-headline mb-2.5">Patches by drop in expected exposure</h3>
                  <ul className="space-y-2">
                    {choke.data.patches.map((p) => (
                      <li key={p.record} className="rounded-[10px] border border-hairline bg-raised p-3 text-[12.5px]">
                        <div className="mono">{p.vuln}</div>
                        <div className="text-fg-3">{p.name} on {p.device}</div>
                        <div className="flex items-center justify-between mt-1.5">
                          <span className="text-fg-2 mono">{p.exposureBefore.toFixed(2)} → <span className="text-ok font-medium">{p.exposureAfter.toFixed(2)}</span></span>
                          <Button size="sm" onClick={() => apply({ type: 'patch', vuln: p.vuln, device: p.device })}>Apply</Button>
                        </div>
                      </li>
                    ))}
                    {choke.data.patches.length === 0 && <li className="text-fg-3 text-[12.5px]">No single patch lowers exposure.</li>}
                  </ul>
                </div>
                <div>
                  <h3 className="text-[13px] font-medium text-headline mb-2.5">Connections to block</h3>
                  <ul className="space-y-2">
                    {choke.data.edges.map((e) => (
                      <li key={e.id} className="rounded-[10px] border border-hairline bg-raised p-3 text-[12.5px]">
                        <div className="mono">{e.from} → {e.to}</div>
                        <div className="text-fg-3">{e.protocol}: removes {e.crownCut} crown jewel{e.crownCut === 1 ? '' : 's'}, {e.reachCut} device{e.reachCut === 1 ? '' : 's'}</div>
                        <div className="flex justify-end mt-1.5"><Button size="sm" onClick={() => apply({ type: 'disableConnection', from: e.from, to: e.to })}>Apply</Button></div>
                      </li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="text-[13px] font-medium text-headline mb-2.5">Devices to isolate (choke points)</h3>
                  <ul className="space-y-2">
                    {choke.data.nodes.map((n) => (
                      <li key={n.id} className="rounded-[10px] border border-hairline bg-raised p-3 text-[12.5px]">
                        <div className="mono">{n.id}</div>
                        <div className="text-fg-3">Removes {n.crownCut} crown jewel{n.crownCut === 1 ? '' : 's'} and {n.reachCut} other device{n.reachCut === 1 ? '' : 's'}</div>
                        <div className="flex justify-end mt-1.5"><Button size="sm" onClick={() => apply({ type: 'isolate', device: n.id })}>Apply</Button></div>
                      </li>
                    ))}
                  </ul>
                </div>
                <p className="lg:col-span-3 text-[11.5px] text-fg-3">{choke.data.method}</p>
              </div>
            )}
          </Panel>
          {s && <div className="flex gap-2 flex-wrap">{s.compromised.map((c) => <Tag key={c} tone="crit">Compromised: {c}</Tag>)}</div>}
        </div>
      </div>
    </div>
  );
}
