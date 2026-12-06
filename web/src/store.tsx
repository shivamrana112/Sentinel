// Global client state. The engine is the source of truth; this context only
// caches its latest answers and re-fetches after anything that mutates it.
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { call } from './api';
import type { Investigation, Overview, Scenario, Topology } from './types';

export type Toast = { id: number; tone: 'ok' | 'error' | 'info'; text: string };

interface Store {
  topology: Topology | null;
  overview: Overview | null;
  scenarios: Scenario[];
  investigation: Investigation | null;
  setInvestigation: (i: Investigation | null) => void;
  selected: string | null;
  select: (id: string | null) => void;
  highlightPath: string[] | null;
  setHighlightPath: (p: string[] | null) => void;
  loading: boolean;
  error: string | null;
  revision: number; // bumps whenever the network changed
  refresh: () => Promise<void>;
  run: <T>(cmd: string, args?: Record<string, unknown>, opts?: { success?: string; mutates?: boolean }) => Promise<T | null>;
  toasts: Toast[];
  toast: (tone: Toast['tone'], text: string) => void;
  dismiss: (id: number) => void;
}

const Ctx = createContext<Store | null>(null);

export function SentinelProvider({ children }: { children: ReactNode }) {
  const [topology, setTopology] = useState<Topology | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [investigation, setInvestigation] = useState<Investigation | null>(null);
  const [selected, select] = useState<string | null>(null);
  const [highlightPath, setHighlightPath] = useState<string[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [revision, setRevision] = useState(0);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastId = useRef(0);

  const toast = useCallback((tone: Toast['tone'], text: string) => {
    const id = ++toastId.current;
    setToasts((t) => [...t.slice(-3), { id, tone, text }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), tone === 'error' ? 7000 : 4000);
  }, []);
  const dismiss = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);

  const refresh = useCallback(async () => {
    try {
      const [t, o] = await Promise.all([call<Topology>('topology'), call<Overview>('overview')]);
      setTopology(t);
      setOverview(o);
      setError(null);
      setRevision((r) => r + 1);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  const run = useCallback(
    async <T,>(cmd: string, args: Record<string, unknown> = {}, opts: { success?: string; mutates?: boolean } = {}) => {
      try {
        const r = await call<T>(cmd, args);
        if (opts.success) toast('ok', opts.success);
        if (opts.mutates) await refresh();
        return r;
      } catch (e) {
        toast('error', (e as Error).message);
        return null;
      }
    },
    [refresh, toast],
  );

  useEffect(() => {
    refresh();
    call<Scenario[]>('scenarios').then(setScenarios).catch(() => {});
  }, [refresh]);

  const value = useMemo<Store>(
    () => ({
      topology, overview, scenarios, investigation, setInvestigation, selected, select, highlightPath,
      setHighlightPath, loading, error, revision, refresh, run, toasts, toast, dismiss,
    }),
    [topology, overview, scenarios, investigation, selected, highlightPath, loading, error, revision, refresh, run, toasts, toast, dismiss],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSentinel() {
  const s = useContext(Ctx);
  if (!s) throw new Error('useSentinel outside provider');
  return s;
}

// ---------------------------------------------------------------- routing
export type Route = 'command' | 'topology' | 'investigate' | 'vulns' | 'simulator' | 'lab' | 'reports';
const ROUTES: Route[] = ['command', 'topology', 'investigate', 'vulns', 'simulator', 'lab', 'reports'];

export function useRoute(): [Route, (r: Route) => void] {
  const parse = () => {
    const h = window.location.hash.replace(/^#\/?/, '') as Route;
    return ROUTES.includes(h) ? h : 'command';
  };
  const [route, setRoute] = useState<Route>(parse);
  useEffect(() => {
    const on = () => setRoute(parse());
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  const go = useCallback((r: Route) => {
    window.location.hash = `/${r}`;
  }, []);
  return [route, go];
}

export function navigate(r: Route) {
  window.location.hash = `/${r}`;
}
