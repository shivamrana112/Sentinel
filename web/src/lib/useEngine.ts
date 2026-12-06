import { useCallback, useEffect, useState } from 'react';
import { call } from '../api';
import { useSentinel } from '../store';

// Fetch an engine command and re-fetch whenever the network revision changes.
export function useEngine<T>(cmd: string | null, args: Record<string, unknown> = {}, deps: unknown[] = []) {
  const { revision } = useSentinel();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const key = JSON.stringify(args);

  const load = useCallback(async () => {
    if (!cmd) return;
    setLoading(true);
    try {
      setData(await call<T>(cmd, JSON.parse(key)));
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [cmd, key]);

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [load, revision, ...deps]);

  return { data, error, loading, reload: load, setData };
}
