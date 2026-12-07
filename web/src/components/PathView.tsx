import { ChevronRight } from 'lucide-react';
import type { AttackPath } from '../types';
import { pct } from '../lib/format';
import { DeviceIcon } from './DeviceIcon';
import { Tag } from './ui';

// One attack path as a horizontal chain: device, hop (protocol, technique,
// likelihood, enabling vulnerability), device, ...
export function PathChain({ path, compact }: { path: AttackPath; compact?: boolean }) {
  return (
    <div className="flex flex-wrap items-stretch gap-y-2">
      {path.nodes.map((n, i) => (
        <div key={`${n.id}-${i}`} className="flex items-stretch">
          <div className={`rounded-[8px] border px-2 py-1.5 min-w-0 ${n.status === 'compromised' ? 'border-danger/40 bg-danger/6' : n.criticality >= 5 ? 'border-amber/60 bg-amber/8' : 'border-hairline bg-raised'}`}>
            <div className="flex items-center gap-1.5">
              <DeviceIcon type={n.type} className="size-3.5 text-fg-2" />
              <span className="mono text-[12px] text-headline">{n.id}</span>
            </div>
            {!compact && <div className="text-[11px] text-fg-3 truncate max-w-[150px]">{n.name}</div>}
          </div>
          {i < path.hops.length && (
            <div className="flex flex-col justify-center items-center px-1.5 min-w-[78px]">
              <span className="text-[10.5px] text-fg-2 mono">{path.hops[i].protocol}</span>
              <span className="flex items-center"><span className="w-6 border-t-2 border-danger/70" /><ChevronRight className="size-3 -ml-1 text-crit" strokeWidth={2.5} /></span>
              <span className="text-[10.5px] text-fg-2 mono">{pct(path.hops[i].p)}</span>
              {!compact && path.hops[i].enablingVulns.length > 0 && <span className="text-[10px] text-warn mono">{path.hops[i].enablingVulns[0]}</span>}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

export function PathFacts({ path }: { path: AttackPath }) {
  return (
    <div className="flex flex-wrap gap-1.5">
      <Tag>{path.hopCount} hop{path.hopCount === 1 ? '' : 's'}</Tag>
      <Tag tone="crit">Likelihood {pct(path.probability)}</Tag>
      <Tag>Cost {path.cost.toFixed(2)}</Tag>
      {path.maxCvss > 0 && <Tag tone={path.maxCvss >= 9 ? 'crit' : path.maxCvss >= 7 ? 'warn' : 'fg-3'}>Max CVSS {path.maxCvss.toFixed(1)}</Tag>}
      {path.techniqueChain && <Tag className="mono">{path.techniqueChain}</Tag>}
    </div>
  );
}
