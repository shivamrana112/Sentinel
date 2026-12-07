import { useState } from 'react';
import { ShieldAlert, ShieldOff, Radar, Trash2, X, Plug, PlugZap, ShieldCheck, Hash } from 'lucide-react';
import { useSentinel, navigate } from '../store';
import { useEngine } from '../lib/useEngine';
import type { DeviceDetail, Investigation, RiskFactor } from '../types';
import { Bar, Button, KeyValue, Spinner, Tag, ErrorNote } from './ui';
import { DeviceIcon } from './DeviceIcon';
import { actionTone, num, pct, SEGMENT_SHORT, severityTone, TYPE_LABEL } from '../lib/format';

export const FACTOR_LABEL: Record<RiskFactor, string> = {
  severity: 'Vulnerability severity',
  criticality: 'Asset criticality',
  reach: 'Reach from compromise',
  kev: 'Known exploited (KEV)',
  exposure: 'Exposure',
  downstream: 'Downstream reach',
};

export function RiskBreakdown({ risk }: { risk: DeviceDetail['risk'] }) {
  return (
    <div>
      <div className="flex items-baseline gap-2">
        <span className="display text-[34px] leading-none">{risk.score.toFixed(1)}</span>
        <span className="text-fg-3 text-xs">of 100</span>
        <Tag tone={actionTone(risk.action)} className="ml-auto">{risk.action}</Tag>
      </div>
      <div className="mt-4 space-y-3">
        {(Object.keys(FACTOR_LABEL) as RiskFactor[]).map((f) => (
          <div key={f} className="grid grid-cols-[1fr_auto] gap-x-2 gap-y-0.5 items-center">
            <span className="text-[12.5px] text-fg-2">{FACTOR_LABEL[f]}</span>
            <span className="text-[11.5px] text-fg-3 mono">
              {risk.weights[f].toFixed(2)} × {risk.factors[f].toFixed(2)} = <span className="text-fg">{risk.contributions[f].toFixed(1)}</span>
            </span>
            <Bar value={risk.contributions[f]} max={100 * risk.weights[f]} tone={actionTone(risk.action)} className="col-span-2" />
          </div>
        ))}
      </div>
      <p className="mt-3 text-[11.5px] text-fg-3 leading-relaxed">
        Score = 100 × Σ weight × factor. Reach is e<sup>−cost</sup> of the most probable path from the compromised set; downstream is the share of devices this one can reach (BFS). Act ≥ 65, Attend ≥ 40.
      </p>
    </div>
  );
}

export function DeviceDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { run, setInvestigation, revision } = useSentinel();
  const { data: d, error, loading } = useEngine<DeviceDetail>('device', { id }, [revision]);
  const [tab, setTab] = useState<'overview' | 'vulns' | 'links'>('overview');

  if (error) return <div className="p-4"><ErrorNote>{error}</ErrorNote></div>;
  if (!d) return <div className="p-4">{loading && <Spinner label="Loading device" />}</div>;

  const compromised = d.status === 'compromised';
  const isolated = d.status === 'isolated';
  const openVulns = d.vulnerabilities.filter((v) => !v.patched);

  return (
    <div className="flex flex-col h-full min-h-0">
      <header className="p-5 border-b hairline">
        <div className="flex items-start gap-3">
          <div className="size-10 rounded-full grid place-items-center bg-canvas ring-1 ring-hairline shrink-0">
            <DeviceIcon type={d.type} className="size-[18px] text-canvas-text" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="display text-[22px] leading-tight">{d.name}</div>
            <div className="mono text-fg-3 text-xs mt-0.5">{d.id}</div>
          </div>
          <button onClick={onClose} aria-label="Close device panel" className="text-fg-3 hover:text-fg"><X className="size-4" /></button>
        </div>
        <div className="flex flex-wrap gap-1.5 mt-3">
          {compromised && <Tag tone="crit">Simulated compromise</Tag>}
          {isolated && <Tag>Isolated</Tag>}
          {d.criticality >= 5 && <Tag tone="warn">Crown jewel</Tag>}
          {d.hardened && <Tag tone="ok">MFA and EDR enforced</Tag>}
          <Tag>{TYPE_LABEL[d.type] ?? d.type}</Tag>
          <Tag>{SEGMENT_SHORT[d.segment] ?? d.segment}</Tag>
        </div>
        <div className="flex flex-wrap gap-2 mt-3">
          {!isolated && (
            <Button size="sm" tone={compromised ? 'default' : 'danger'} onClick={() =>
              run('setCompromised', { id: d.id, value: !compromised }, { mutates: true, success: compromised ? `${d.id} returned to normal` : `${d.id} marked as compromised (simulation)` })}>
              {compromised ? <><ShieldOff className="size-3.5" />Clear compromise</> : <><ShieldAlert className="size-3.5" />Mark compromised</>}
            </Button>
          )}
          {compromised && (
            <Button size="sm" tone="primary" onClick={async () => {
              const r = await run<Investigation>('investigate', {}, { mutates: true, success: 'Investigation complete' });
              if (r) { setInvestigation(r); navigate('investigate'); }
            }}><Radar className="size-3.5" />Investigate</Button>
          )}
          {!isolated && d.type !== 'internet' && (
            <Button size="sm" onClick={() => run('intervene', { type: 'isolate', device: d.id }, { mutates: true, success: `${d.id} isolated. Undo it from the simulator.` })}>Isolate</Button>
          )}
          {!d.hardened && d.type !== 'internet' && (
            <Button size="sm" onClick={() => run('intervene', { type: 'harden', device: d.id }, { mutates: true, success: `MFA and EDR enforced on ${d.id}` })}><ShieldCheck className="size-3.5" />Harden</Button>
          )}
        </div>
      </header>

      <div className="flex gap-1 px-5 pt-3 border-b hairline" role="tablist">
        {([['overview', 'Overview'], ['vulns', `Vulnerabilities (${openVulns.length})`], ['links', `Connections (${d.outgoing.length + d.incoming.length})`]] as const).map(([k, l]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
            className={`px-2.5 pb-2.5 text-[13px] border-b-2 -mb-px ${tab === k ? 'border-primary text-primary font-medium' : 'border-transparent text-fg-3 hover:text-fg'}`}>
            {l}
          </button>
        ))}
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto p-5 space-y-6">
        {tab === 'overview' && (
          <>
            <KeyValue rows={[
              ['Role', d.role],
              ['Hostname', <span className="mono">{d.hostname}</span>],
              ['IP address', <span className="mono">{d.ip}</span>],
              ['Operating system', d.os],
              ['Owner', d.owner],
              ['Criticality', `${d.criticality} of 5`],
              ['Exposure', d.exposure >= 0.9 ? 'Internet facing' : `${num(d.exposure, 1)} (internal)`],
            ]} />
            <div className="rounded-[10px] bg-surface border border-hairline p-3 text-[12px] text-fg-2 flex gap-2">
              <Hash className="size-3.5 mt-0.5 text-info shrink-0" />
              <span>
                Found through the device-ID hash table (separate chaining): bucket {d.hashLookup.bucket} of {d.hashLookup.capacity}, position {d.hashLookup.chainPosition} in its chain.
              </span>
            </div>
            <div>
              <h3 className="display text-[19px] mb-2">Risk score</h3>
              <RiskBreakdown risk={d.risk} />
            </div>
            {d.type !== 'internet' && (
              <Button size="sm" tone="ghost" className="text-crit" onClick={() => {
                if (confirm(`Remove ${d.id} from the network model? Its connections are deleted too. Reload the scenario to bring it back.`)) {
                  run('removeDevice', { id: d.id }, { mutates: true, success: `${d.id} removed from the topology` }).then(() => onClose());
                }
              }}><Trash2 className="size-3.5" />Remove device</Button>
            )}
          </>
        )}

        {tab === 'vulns' && (
          <div className="space-y-3">
            {d.vulnerabilities.length === 0 && <div className="text-fg-2 text-[13px]">No vulnerabilities are recorded for this device.</div>}
            {d.vulnerabilities.map((v) => (
              <div key={v.record} className="rounded-[10px] border border-hairline bg-surface p-3.5">
                <div className="flex items-start gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="mono text-[12.5px] text-fg">{v.id}</div>
                    <div className="text-[13px] text-fg-2">{v.name}</div>
                  </div>
                  <Tag tone={v.patched ? 'ok' : severityTone(v.cvss)}>{v.patched ? 'Patched' : `CVSS ${v.cvss.toFixed(1)}`}</Tag>
                </div>
                <p className="text-[12.5px] text-fg-2 mt-1.5">{v.summary}</p>
                <div className="flex flex-wrap items-center gap-1.5 mt-2">
                  {v.kev && <Tag tone="crit">CISA KEV</Tag>}
                  {v.synthetic && <Tag>Configuration weakness, analyst-rated</Tag>}
                  <Tag>Reachable over {v.service}</Tag>
                  <Tag>{v.technique}</Tag>
                  {!v.patched && (
                    <Button size="sm" className="ml-auto" onClick={() => run('intervene', { type: 'patch', vuln: v.id, device: d.id }, { mutates: true, success: `${v.id} patched on ${d.id}` })}>Patch</Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}

        {tab === 'links' && (
          <div className="space-y-5">
            {([['Outgoing: where an attacker on this device could move', d.outgoing, 'to'], ['Incoming: who could move to this device', d.incoming, 'from']] as const).map(([title, list, side]) => (
              <div key={title}>
                <h3 className="text-[13px] font-medium text-headline mb-2">{title}</h3>
                {list.length === 0 && <div className="text-fg-3 text-[12.5px]">None</div>}
                <ul className="space-y-1">
                  {list.map((c) => (
                    <li key={c.id} className="grid grid-cols-[1fr_auto_auto] items-center gap-2 px-1 py-2 border-b hairline last:border-b-0">
                      <span className="min-w-0">
                        <span className="mono text-[12px] text-fg block truncate">{side === 'to' ? c.to : c.from}</span>
                        <span className="text-[11.5px] text-fg-3">{c.protocol} {c.technique}{c.enablingVulns.length ? `, eased by ${c.enablingVulns[0]}` : ''}</span>
                      </span>
                      <span className={`mono text-[12px] ${c.enabled ? 'text-fg-2' : 'text-fg-3 line-through'}`} title="Estimated hop success likelihood">{pct(c.p)}</span>
                      <button
                        title={c.userDisabled ? 'Re-enable connection' : 'Disable connection (firewall rule)'}
                        aria-label={c.userDisabled ? 'Re-enable connection' : 'Disable connection'}
                        className="text-fg-3 hover:text-fg"
                        onClick={() => run('setConnectionEnabled', { from: c.from, to: c.to, enabled: c.userDisabled }, { mutates: true, success: c.userDisabled ? 'Connection re-enabled' : 'Connection disabled' })}
                      >
                        {c.userDisabled ? <PlugZap className="size-4" /> : <Plug className="size-4" />}
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
