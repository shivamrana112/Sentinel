import { useState, type ReactNode } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity, Bug, FileText, FlaskConical, Gauge, MessageSquareText, Network, Radar, ShieldAlert, SlidersHorizontal, X,
} from 'lucide-react';
import { SentinelProvider, useRoute, useSentinel, type Route } from './store';
import { GlobalSearch } from './components/GlobalSearch';
import { AskPanel } from './components/AskPanel';
import { Button, ErrorNote, Select, Spinner } from './components/ui';
import { clsx } from './lib/format';
import { CommandCentre } from './pages/CommandCentre';
import { TopologyPage } from './pages/Topology';
import { InvestigationPage } from './pages/Investigation';
import { VulnerabilitiesPage } from './pages/Vulnerabilities';
import { SimulatorPage } from './pages/Simulator';
import { LabPage } from './pages/Lab';
import { ReportsPage } from './pages/Reports';

const NAV: { route: Route; label: string; icon: typeof Gauge }[] = [
  { route: 'command', label: 'Command centre', icon: Gauge },
  { route: 'topology', label: 'Network topology', icon: Network },
  { route: 'investigate', label: 'Investigation', icon: Radar },
  { route: 'vulns', label: 'Vulnerabilities', icon: Bug },
  { route: 'simulator', label: 'What-if simulator', icon: SlidersHorizontal },
  { route: 'lab', label: 'DSA laboratory', icon: FlaskConical },
  { route: 'reports', label: 'Reports and history', icon: FileText },
];

function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="size-7" aria-hidden>
      <circle cx="16" cy="16" r="9.5" fill="none" stroke="#34d3f5" strokeWidth="2" />
      <circle cx="16" cy="16" r="3.2" fill="#34d3f5" />
      <circle cx="16" cy="16" r="14" fill="none" stroke="#34d3f5" strokeOpacity=".35" strokeWidth="1.5" />
    </svg>
  );
}

function Shell() {
  const [route, go] = useRoute();
  const { overview, loading, error, refresh, run, scenarios, setInvestigation, select, setHighlightPath, toasts, dismiss } = useSentinel();
  const [ask, setAsk] = useState(false);
  const [switching, setSwitching] = useState(false);

  const loadScenario = async (id: string) => {
    setSwitching(true);
    const r = await run('loadScenario', { id }, { mutates: true, success: `Scenario ${id} loaded` });
    if (r) { setInvestigation(null); select(null); setHighlightPath(null); }
    setSwitching(false);
  };

  let page: ReactNode;
  switch (route) {
    case 'topology': page = <TopologyPage />; break;
    case 'investigate': page = <InvestigationPage />; break;
    case 'vulns': page = <VulnerabilitiesPage />; break;
    case 'simulator': page = <SimulatorPage />; break;
    case 'lab': page = <LabPage />; break;
    case 'reports': page = <ReportsPage />; break;
    default: page = <CommandCentre />;
  }

  const compromised = overview?.compromised ?? [];

  return (
    <div className="h-full flex">
      {/* Rail */}
      <nav aria-label="Sections" className="no-print w-[64px] xl:w-[220px] shrink-0 border-r hairline bg-ink-1 flex flex-col">
        <div className="h-14 flex items-center gap-2.5 px-4 border-b hairline">
          <Mark />
          <span className="hidden xl:block display text-[17px] tracking-tight">Sentinel</span>
        </div>
        <ul className="p-2 space-y-0.5 flex-1">
          {NAV.map(({ route: r, label, icon: Icon }) => (
            <li key={r}>
              <button
                onClick={() => go(r)}
                aria-current={route === r ? 'page' : undefined}
                title={label}
                className={clsx(
                  'w-full flex items-center gap-3 h-9 rounded-md px-3 text-[13px] transition-colors',
                  route === r ? 'bg-ink-3 text-fg' : 'text-fg-3 hover:text-fg-2 hover:bg-ink-2',
                )}
              >
                <Icon className={clsx('size-4 shrink-0', route === r && 'text-signal')} />
                <span className="hidden xl:inline truncate">{label}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="hidden xl:block p-4 text-[11px] text-fg-3 leading-relaxed border-t hairline">
          Synthetic network. Every finding is a simulated possibility, not an observed intrusion.
        </div>
      </nav>

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top bar */}
        <header className="no-print h-14 shrink-0 border-b hairline flex items-center gap-3 px-4 bg-ink-1">
          <GlobalSearch />
          <div className="flex-1" />
          <div className="hidden lg:flex items-center gap-2 text-[12.5px]">
            {compromised.length > 0 ? (
              <span className="flex items-center gap-1.5 text-crit">
                <ShieldAlert className="size-4" />
                {compromised.length === 1 ? `${compromised[0].id} marked compromised` : `${compromised.length} devices marked compromised`}
              </span>
            ) : (
              <span className="flex items-center gap-1.5 text-ok"><Activity className="size-4" />No simulated compromise</span>
            )}
          </div>
          <Select value={overview?.scenario ?? 'A'} onChange={loadScenario} className="w-[230px]">
            {scenarios.map((s) => (
              <option key={s.id} value={s.id}>Scenario {s.id}: {s.title}</option>
            ))}
          </Select>
          <Button onClick={() => setAsk(true)} tone="ghost"><MessageSquareText className="size-4" /><span className="hidden md:inline">Ask</span></Button>
        </header>

        <main className="flex-1 min-h-0 overflow-y-auto relative">
          {error ? (
            <div className="p-8 max-w-xl space-y-3">
              <ErrorNote>{error}</ErrorNote>
              <div className="text-fg-2 text-[13px]">
                Start the API bridge with <span className="mono text-fg">npm start</span> inside <span className="mono text-fg">server/</span> after building the engine with <span className="mono text-fg">python engine/build.py</span>.
              </div>
              <Button onClick={refresh}>Retry connection</Button>
            </div>
          ) : loading ? (
            <div className="p-8"><Spinner label="Connecting to the analysis engine" /></div>
          ) : (
            <motion.div key={route} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.15 }} className="min-h-full">
              {page}
            </motion.div>
          )}
          {switching && (
            <div className="absolute inset-0 bg-ink-1/70 grid place-items-center"><Spinner label="Rebuilding network from seed" /></div>
          )}
        </main>
      </div>

      <AskPanel open={ask} onClose={() => setAsk(false)} />

      <div className="fixed bottom-4 right-4 z-[60] flex flex-col gap-2 w-[360px] max-w-[calc(100vw-2rem)] no-print" aria-live="polite">
        <AnimatePresence>
          {toasts.map((t) => (
            <motion.div
              key={t.id}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              className={clsx(
                'rounded-lg border px-3 py-2.5 text-[13px] flex gap-2 items-start bg-ink-2 shadow-xl shadow-black/40',
                t.tone === 'error' ? 'border-crit/40 text-crit' : t.tone === 'ok' ? 'border-ok/30 text-fg' : 'border-line text-fg',
              )}
            >
              <span className={clsx('mt-1.5 size-1.5 rounded-full shrink-0', t.tone === 'error' ? 'bg-crit' : t.tone === 'ok' ? 'bg-ok' : 'bg-signal')} />
              <span className="flex-1">{t.text}</span>
              <button onClick={() => dismiss(t.id)} aria-label="Dismiss" className="text-fg-3 hover:text-fg"><X className="size-3.5" /></button>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <SentinelProvider>
      <Shell />
    </SentinelProvider>
  );
}
