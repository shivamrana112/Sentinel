// Trie-backed autocomplete. Every keystroke asks the engine's Trie for the
// prefix; the operation count it reports is shown so the structure is visible.
import { useEffect, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import { call } from '../api';
import { useSentinel, navigate } from '../store';
import { clsx } from '../lib/format';

interface Hit {
  kind: string;
  label: string;
  device?: string;
  deviceName?: string;
  vuln?: string;
  vulnName?: string;
  affected?: number;
}
interface SearchResult {
  results: Hit[];
  nodesVisited: number;
  totalWithPrefix: number;
  trieNodes: number;
}

const KIND: Record<string, string> = { device: 'Device', hostname: 'Hostname', ip: 'IP', name: 'Name', vuln: 'Vulnerability' };

export function GlobalSearch() {
  const { select } = useSentinel();
  const [q, setQ] = useState('');
  const [res, setRes] = useState<SearchResult | null>(null);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!q.trim()) { setRes(null); return; }
    let live = true;
    const t = setTimeout(() => {
      call<SearchResult>('search', { prefix: q.trim(), limit: 8 }).then((r) => live && (setRes(r), setActive(0))).catch(() => {});
    }, 60);
    return () => { live = false; clearTimeout(t); };
  }, [q]);

  useEffect(() => {
    const onDoc = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === '/' && !(e.target instanceof HTMLInputElement) && !(e.target instanceof HTMLTextAreaElement)) {
        e.preventDefault();
        box.current?.querySelector('input')?.focus();
      }
    };
    document.addEventListener('mousedown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => { document.removeEventListener('mousedown', onDoc); document.removeEventListener('keydown', onKey); };
  }, []);

  const choose = (h: Hit) => {
    setOpen(false);
    setQ('');
    if (h.device) {
      select(h.device);
      navigate('topology');
    } else if (h.vuln) {
      sessionStorage.setItem('sentinel.vulnFilter', h.vuln);
      navigate('vulns');
      window.dispatchEvent(new Event('sentinel:vulnFilter'));
    }
  };

  const items = res?.results ?? [];
  return (
    <div ref={box} className="relative w-full max-w-[460px]">
      <div className="flex items-center gap-2 h-10 rounded-[8px] bg-raised border border-hairline px-3 focus-within:border-teal focus-within:ring-2 focus-within:ring-teal/20">
        <Search className="size-4 text-fg-3" />
        <input
          value={q}
          onChange={(e) => { setQ(e.target.value); setOpen(true); }}
          onFocus={() => setOpen(true)}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown') { e.preventDefault(); setActive((a) => Math.min(items.length - 1, a + 1)); }
            if (e.key === 'ArrowUp') { e.preventDefault(); setActive((a) => Math.max(0, a - 1)); }
            if (e.key === 'Enter' && items[active]) choose(items[active]);
            if (e.key === 'Escape') setOpen(false);
          }}
          placeholder="Search devices, IPs, hostnames, CVEs"
          aria-label="Search the network"
          className="flex-1 bg-transparent text-[13px] placeholder:text-fg-3 outline-none min-w-0"
        />
        <kbd className="hidden sm:block mono text-[10px] text-fg-3 border border-hairline rounded px-1.5 bg-surface">/</kbd>
      </div>
      {open && q.trim() && res && (
        <div className="absolute z-40 mt-1.5 w-full rounded-[10px] bg-raised border border-hairline shadow-[var(--shadow-pop)] overflow-hidden">
          {items.length === 0 ? (
            <div className="px-3 py-3 text-[13px] text-fg-2">
              Nothing starts with “{q}”. The trie walked {res.nodesVisited} nodes before the prefix ran out.
            </div>
          ) : (
            <ul role="listbox">
              {items.map((h, i) => (
                <li key={`${h.kind}-${h.label}`}>
                  <button
                    onMouseEnter={() => setActive(i)}
                    onClick={() => choose(h)}
                    className={clsx('w-full text-left px-3 py-2 flex items-center gap-3', i === active ? 'bg-tint' : '')}
                  >
                    <span className="w-[86px] shrink-0 text-[11px] text-fg-3">{KIND[h.kind] ?? h.kind}</span>
                    <span className="flex-1 min-w-0">
                      <span className="mono text-headline block truncate">{h.label}</span>
                      <span className="text-[11.5px] text-fg-3 block truncate">
                        {h.deviceName ?? (h.vulnName ? `${h.vulnName}, open on ${h.affected} device${h.affected === 1 ? '' : 's'}` : '')}
                      </span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
          <div className="px-3 py-2 border-t hairline bg-surface text-[11px] text-fg-3">
            Trie prefix search: {res.totalWithPrefix} indexed terms share this prefix, {res.nodesVisited} nodes visited of {res.trieNodes}
          </div>
        </div>
      )}
    </div>
  );
}
