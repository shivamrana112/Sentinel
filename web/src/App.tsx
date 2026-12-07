import { useState, type ReactNode } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity, Bug, FileText, FlaskConical, Gauge, Lock, MessageSquareText, Network, Radar, ShieldAlert, SlidersHorizontal, X,
} from 'lucide-react';
import { SentinelProvider, useRoute, useSentinel, type Route } from './store';
import { GlobalSearch } from './components/GlobalSearch';
import { AskPanel } from './components/AskPanel';
import { Button, ErrorNote, Select, Spinner } from './components/ui';
import { clsx, us } from './lib/format';
import { engineTiming } from './api';
import { LIGHT } from './lib/palette';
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
      <rect x="1" y="1" width="30" height="30" rx="8" fill={LIGHT.primary} />
      <path d="M5.5 16 10.75 9.25H21.25L26.5 16 21.25 22.75H10.75Z" fill="none" stroke="white" strokeOpacity=".88" strokeWidth="1.4" strokeLinejoin="round" />
      <path d="M5.5 16H11.4" stroke="#6cd0bf" strokeWidth="1.6" strokeLinecap="round" />
      <circle cx="16" cy="16" r="4.6" fill="none" stroke={LIGHT.amber} strokeOpacity=".55" strokeWidth="1.1" />
      <circle cx="16" cy="16" r="2.6" fill={LIGHT.amber} />
      <g fill="white">
        <circle cx="10.75" cy="9.25" r="1.45" />
        <circle cx="21.25" cy="9.25" r="1.45" />
        <circle cx="26.5" cy="16" r="1.45" />
        <circle cx="21.25" cy="22.75" r="1.45" />
        <circle cx="10.75" cy="22.75" r="1.45" />
      </g>
      <circle cx="5.5" cy="16" r="1.9" fill="#6cd0bf" />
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
  const scenario = scenarios.find((s) => s.id === overview?.scenario);
  const micros = engineTiming();

  return (
    <div className="h-full flex bg-paper">
      {/* Sidebar */}
      <nav aria-label="Sections" className="no-print w-[64px] xl:w-[232px] shrink-0 border-r hairline bg-paper flex flex-col">
        <div className="h-16 flex items-center gap-2.5 px-4">
          <Mark />
          <span className="hidden xl:block display text-[21px] leading-none">Sentinel</span>
        </div>
        <ul className="px-2 xl:px-3 pt-2 space-y-0.5 flex-1">
          {NAV.map(({ route: r, label, icon: Icon }) => (
            <li key={r}>
              <button
                onClick={() => go(r)}
                aria-current={route === r ? 'page' : undefined}
                title={label}
                className={clsx(
                  'relative w-full flex items-center gap-3 h-9 rounded-[7px] px-3 text-[13.5px] transition-colors',
                  route === r ? 'text-primary font-medium bg-surface' : 'text-fg-2 hover:text-fg hover:bg-surface/70',
                )}
              >
                {route === r && <span aria-hidden className="absolute left-0 top-2 bottom-2 w-[2px] rounded-full bg-primary" />}
                <Icon className={clsx('size-4 shrink-0', route === r ? 'text-primary' : 'text-fg-3')} strokeWidth={1.8} />
                <span className="hidden xl:inline truncate">{label}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="hidden xl:block mx-3 mb-3 p-3 rounded-[10px] border hairline bg-surface text-[11.5px] text-fg-3 leading-relaxed">
          Synthetic network. Every finding is a simulated possibility, not an observed intrusion.
        </div>
      </nav>

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top bar */}
        <header className="no-print h-16 shrink-0 border-b hairline flex items-center gap-3 px-5 lg:px-8 bg-paper">
          <GlobalSearch />
          <div className="flex-1" />
          <div className="hidden lg:flex items-center gap-2 text-[13px] whitespace-nowrap">
            {compromised.length > 0 ? (
              <span className="flex items-center gap-1.5 text-crit">
                <ShieldAlert className="size-4" />
                {compromised.length === 1 ? `${compromised[0].id} marked compromised` : `${compromised.length} devices marked compromised`}
              </span>
            ) : (
              <span className="flex items-center gap-1.5 text-ok"><Activity className="size-4" />No simulated compromise</span>
            )}
          </div>
          <Select value={overview?.scenario ?? 'A'} onChange={loadScenario} className="w-[240px]">
            {scenarios.map((s) => (
              <option key={s.id} value={s.id}>Scenario {s.id}: {s.title}</option>
            ))}
          </Select>
          <Button onClick={() => setAsk(true)}><MessageSquareText className="size-4" /><span className="hidden md:inline">Ask</span></Button>
        </header>

        <main className="flex-1 min-h-0 overflow-y-auto relative">
          {error ? (
            <div className="p-8 lg:p-10 max-w-xl space-y-4">
              <h1 className="display text-[28px]">The analysis engine is not answering</h1>
              <ErrorNote>{error}</ErrorNote>
              <div className="text-fg-2 text-[13.5px]">
                Start the API bridge with <span className="mono text-fg">npm start</span> inside <span className="mono text-fg">server/</span> after building the engine with <span className="mono text-fg">python engine/build.py</span>.
              </div>
              <Button tone="primary" onClick={refresh}>Retry connection</Button>
            </div>
          ) : loading ? (
            <div className="p-8 lg:p-10 space-y-4 max-w-[1440px]" aria-busy="true">
              <Spinner label="Connecting to the analysis engine" />
              <div className="h-11 w-[52%] rounded-lg bg-tint/80" />
              <div className="h-4 w-[34%] rounded bg-tint/80" />
              <div className="h-[340px] rounded-[14px] bg-tint/60 mt-6" />
            </div>
          ) : (
            <motion.div key={route} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.18, ease: 'easeOut' }} className="min-h-full">
              {page}
            </motion.div>
          )}
          {switching && (
            <div className="absolute inset-0 bg-paper/75 grid place-items-center"><Spinner label="Rebuilding network from seed" /></div>
          )}
        </main>

        {/* Status bar */}
        <footer className="no-print h-9 shrink-0 border-t hairline bg-paper px-5 lg:px-8 flex items-center text-[12px] text-fg-3 overflow-x-auto whitespace-nowrap">
          <ul className="flex items-center divide-x divide-hairline">
            <li className="pr-4">Scenario <span className="text-fg-2">{overview?.scenario ?? '–'}{scenario ? `, ${scenario.title}` : ''}</span></li>
            <li className="px-4">Starting device <span className="mono text-fg-2">{scenario?.start ?? '–'}</span></li>
            <li className="px-4 flex items-center gap-1.5">
              <span aria-hidden className={clsx('size-1.5 rounded-full', error ? 'bg-danger' : loading ? 'bg-amber' : 'bg-teal')} />
              {error ? 'Engine offline' : loading ? 'Connecting' : 'Engine connected'}
              {!error && !loading && micros > 0 && <span className="mono text-fg-2">last command {us(micros)}</span>}
            </li>
            <li className="pl-4 flex items-center gap-1.5"><Lock className="size-3.5" />Runs locally, synthetic data only</li>
          </ul>
        </footer>
      </div>

      <AskPanel open={ask} onClose={() => setAsk(false)} />

      <div className="fixed bottom-12 right-5 z-[60] flex flex-col gap-2 w-[360px] max-w-[calc(100vw-2rem)] no-print" aria-live="polite">
        <AnimatePresence>
          {toasts.map((t) => (
            <motion.div
              key={t.id}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18, ease: 'easeOut' }}
              className={clsx(
                'rounded-[10px] border px-3 py-2.5 text-[13px] flex gap-2 items-start bg-raised shadow-[var(--shadow-pop)]',
                t.tone === 'error' ? 'border-danger/30 text-crit' : 'border-hairline text-fg',
              )}
            >
              <span className={clsx('mt-1.5 size-1.5 rounded-full shrink-0', t.tone === 'error' ? 'bg-danger' : t.tone === 'ok' ? 'bg-teal' : 'bg-primary')} />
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
