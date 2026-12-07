// "Ask Sentinel": a deterministic, rule-based assistant implemented in the C++
// engine. It answers only by calling graph analyses; it never invents findings.
import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { MessageSquareText, X } from 'lucide-react';
import { call } from '../api';
import { Button, inputCls } from './ui';

interface Answer { question: string; intent: string; answer: string[]; mentions: string[] }

const SUGGESTIONS = [
  'what is the blast radius',
  'path from WS-FIN-01 to DB-FIN-01',
  'who can reach DB-CUST-01',
  'why is DC-01 risky',
  'what should I patch first',
];

export function AskPanel({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [q, setQ] = useState('');
  const [log, setLog] = useState<Answer[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const ask = async (question: string) => {
    if (!question.trim()) return;
    setBusy(true);
    setErr(null);
    try {
      const a = await call<Answer>('ask', { question });
      setLog((l) => [a, ...l].slice(0, 12));
      setQ('');
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <motion.aside
          initial={{ x: 40, opacity: 0 }}
          animate={{ x: 0, opacity: 1 }}
          exit={{ x: 40, opacity: 0 }}
          transition={{ duration: 0.18 }}
          className="fixed right-0 top-0 bottom-0 z-50 w-full max-w-[420px] bg-raised border-l border-hairline shadow-[var(--shadow-pop)] flex flex-col no-print"
          aria-label="Ask Sentinel"
        >
          <header className="flex items-center justify-between px-5 h-16 border-b hairline">
            <div className="flex items-center gap-2">
              <MessageSquareText className="size-4 text-primary" />
              <span className="display text-[20px]">Ask Sentinel</span>
            </div>
            <button onClick={onClose} aria-label="Close Ask Sentinel" className="text-fg-3 hover:text-fg"><X className="size-4" /></button>
          </header>
          <div className="px-5 py-3 text-[12.5px] text-fg-2 border-b hairline bg-surface">
            Answers come from the engine's own graph analysis, matched by deterministic rules. No language model is involved, so nothing is invented.
          </div>
          <form
            className="px-5 py-4 flex gap-2"
            onSubmit={(e) => { e.preventDefault(); ask(q); }}
          >
            <input value={q} onChange={(e) => setQ(e.target.value)} className={`${inputCls} flex-1`} placeholder="Ask about the network" aria-label="Question" />
            <Button type="submit" tone="primary" disabled={busy}>Ask</Button>
          </form>
          <div className="px-5 flex flex-wrap gap-1.5">
            {SUGGESTIONS.map((s) => (
              <button key={s} onClick={() => ask(s)} className="text-[11.5px] rounded-full border border-hairline bg-surface px-2.5 py-1 text-fg-2 hover:text-primary hover:border-teal/50">
                {s}
              </button>
            ))}
          </div>
          {err && <div role="alert" className="mx-5 mt-3 text-crit text-[13px]">{err}</div>}
          <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
            {log.map((a, i) => (
              <div key={i} className="rounded-[12px] border border-hairline bg-surface p-3.5">
                <div className="text-[13px] text-fg font-medium">{a.question}</div>
                <div className="text-[11px] text-fg-3 mt-0.5">Matched intent: {a.intent}</div>
                <ul className="mt-2 space-y-1.5">
                  {a.answer.map((line, j) => (
                    <li key={j} className="text-[13px] text-fg-2 leading-relaxed">{line}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </motion.aside>
      )}
    </AnimatePresence>
  );
}
