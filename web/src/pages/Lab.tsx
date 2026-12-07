import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Play } from 'lucide-react';
import { call } from '../api';
import { useSentinel } from '../store';
import { Bar, Button, ErrorNote, Field, PageHeader, Panel, Segmented, Select, Spinner, Tag, inputCls } from '../components/ui';
import { HeapTree } from '../components/HeapTree';
import { TreeView, type TreeNode } from '../components/TreeView';
import { NetworkCanvas, type NodeOverlay } from '../components/NetworkCanvas';
import { clsx, us } from '../lib/format';
import { heatFill, LIGHT } from '../lib/palette';

type Tab = 'graph' | 'heap' | 'hash' | 'avl' | 'trie' | 'matrix' | 'bench' | 'complexity';
const TABS: { value: Tab; label: string }[] = [
  { value: 'graph', label: 'Graph traversal' },
  { value: 'heap', label: 'Min-heap' },
  { value: 'hash', label: 'Hash tables' },
  { value: 'avl', label: 'AVL tree' },
  { value: 'trie', label: 'Trie' },
  { value: 'matrix', label: 'List vs matrix' },
  { value: 'bench', label: 'Benchmarks' },
  { value: 'complexity', label: 'Complexity' },
];

function useLab<T>(cmd: string) {
  const [data, setData] = useState<T | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const send = async (args: Record<string, unknown>) => {
    try {
      setData(await call<T>(cmd, args));
      setErr(null);
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  return { data, err, send, setErr };
}

function Explain({ children }: { children: ReactNode }) {
  return <div className="text-[13px] text-fg-2 leading-relaxed max-w-[75ch] space-y-2">{children}</div>;
}

export function LabPage() {
  const [tab, setTab] = useState<Tab>('graph');
  return (
    <div className="px-5 py-8 lg:px-10 lg:py-10 space-y-8 max-w-[1440px]">
      <PageHeader context="DSA laboratory" title="The structures behind every finding.">
        The same C++ structures that power the investigation, exposed one at a time. Sandboxes are separate from the live network, so experiments here never change the analysis.
      </PageHeader>
      <div className="overflow-x-auto"><Segmented value={tab} onChange={setTab} options={TABS} /></div>
      {tab === 'graph' && <GraphLab />}
      {tab === 'heap' && <HeapLab />}
      {tab === 'hash' && <HashLab />}
      {tab === 'avl' && <AvlLab />}
      {tab === 'trie' && <TrieLab />}
      {tab === 'matrix' && <MatrixLab />}
      {tab === 'bench' && <BenchLab />}
      {tab === 'complexity' && <ComplexityLab />}
    </div>
  );
}

// ---------------------------------------------------------------- graph
interface TraverseStep { id: string; from: string | null; depth?: number; cost?: number }
interface Traverse { steps: TraverseStep[]; edgesExamined?: number; relaxations?: number; decreaseKeys?: number; structure: string; complexity: string; backEdges?: [string, string][] }

function GraphLab() {
  const { topology } = useSentinel();
  const [source, setSource] = useState('WS-FIN-01');
  const [runs, setRuns] = useState<Record<string, Traverse> | null>(null);
  const [step, setStep] = useState(0);
  const [focus, setFocus] = useState<'bfs' | 'dfs' | 'dijkstra'>('bfs');
  const [err, setErr] = useState<string | null>(null);
  const go = async () => {
    try {
      const [b, d, k] = await Promise.all(['bfs', 'dfs', 'dijkstra'].map((a) => call<Traverse>('traverse', { algo: a, source })));
      setRuns({ bfs: b, dfs: d, dijkstra: k });
      setStep(0);
      setErr(null);
    } catch (e) { setErr((e as Error).message); }
  };
  useEffect(() => { go(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const max = runs ? Math.max(...Object.values(runs).map((r) => r.steps.length)) - 1 : 0;
  const overlay = useMemo(() => {
    const o: Record<string, NodeOverlay> = {};
    runs?.[focus].steps.slice(0, step + 1).forEach((s, i) => { o[s.id] = { tone: i === Math.min(step, runs[focus].steps.length - 1) ? 'current' : 'visited', probability: 0.6 }; });
    return o;
  }, [runs, focus, step]);
  const tree = useMemo<[string, string][]>(() => (runs?.[focus].steps.slice(1, step + 1).filter((s) => s.from).map((s) => [s.from!, s.id]) ?? []), [runs, focus, step]);
  if (!topology) return null;
  return (
    <div className="space-y-5">
      <Panel>
        <Explain>
          <p>The network is a directed graph stored as an adjacency list: each device keeps a linked list of outgoing edges, so memory is O(V + E). All three algorithms below run on the live topology from the same source.</p>
          <p><b className="text-fg">BFS</b> uses a circular queue and visits by hop count. <b className="text-fg">DFS</b> uses an explicit linked stack and follows one branch to the end before backtracking; an edge to a vertex still on the stack is a back edge, which means a cycle. <b className="text-fg">Dijkstra</b> uses the indexed min-heap with decrease-key and settles vertices in order of cheapest path cost.</p>
        </Explain>
        <div className="flex flex-wrap items-center gap-2 mt-4">
          <Select value={source} onChange={setSource} className="w-[220px] h-8">{topology.devices.map((d) => <option key={d.id}>{d.id}</option>)}</Select>
          <Button size="sm" tone="primary" onClick={go}><Play className="size-3.5" />Run all three</Button>
          {runs && (
            <>
              <input type="range" min={0} max={max} value={step} onChange={(e) => setStep(+e.target.value)} className="w-60" aria-label="Step" />
              <span className="text-[12.5px] text-fg-2 mono">Step {step + 1} of {max + 1}</span>
            </>
          )}
        </div>
        {err && <div className="mt-3"><ErrorNote>{err}</ErrorNote></div>}
      </Panel>
      {runs && (
        <div className="grid xl:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)] gap-5">
          <div className="grid grid-cols-3 gap-3">
            {(['bfs', 'dfs', 'dijkstra'] as const).map((a) => (
              <button key={a} onClick={() => setFocus(a)} aria-pressed={focus === a} className={clsx('panel p-3 text-left min-w-0 transition-colors', focus === a ? 'border-primary/50 bg-raised' : 'hover:bg-raised')}>
                <div className="flex items-center justify-between">
                  <span className="display text-[17px]">{a === 'dijkstra' ? 'Dijkstra' : a.toUpperCase()}</span>
                  <Tag tone={focus === a ? 'signal' : 'fg-3'}>{runs[a].complexity}</Tag>
                </div>
                <div className="text-[11.5px] text-fg-3 mt-1">{runs[a].structure}</div>
                <div className="text-[11.5px] text-fg-2 mt-1">
                  {a === 'dijkstra' ? `${runs[a].relaxations} relaxations, ${runs[a].decreaseKeys} decrease-keys` : `${runs[a].edgesExamined} edges examined`}
                </div>
                <ol className="mt-2 space-y-0.5 max-h-[360px] overflow-y-auto">
                  {runs[a].steps.map((s, i) => (
                    <li key={s.id} className={clsx('mono text-[11px] px-1 rounded truncate', i === step ? 'bg-primary text-white' : i < step ? 'text-fg' : 'text-fg-3')}>
                      {i + 1}. {s.id}{a === 'dijkstra' ? ` ${s.cost?.toFixed(2)}` : ` d${s.depth}`}
                    </li>
                  ))}
                </ol>
              </button>
            ))}
          </div>
          <Panel title={`${focus === 'dijkstra' ? 'Dijkstra' : focus.toUpperCase()} on the network`} pad={false}>
            <div className="px-5 pb-5"><NetworkCanvas topology={topology} overlay={overlay} treeEdges={tree} dimUnmarked interactive={false} compact className="h-[460px] rounded-[12px]" /></div>
          </Panel>
        </div>
      )}
    </div>
  );
}

// ----------------------------------------------------------------- heap
interface HeapState { array: { handle: number; key: number }[]; size: number; comparisons: number; swaps: number; last: { op: string; handle?: number; key?: number; moves: [number, number][]; comparisons: number; oldKey?: number } }
function HeapLab() {
  const { data, err, send } = useLab<HeapState>('labHeap');
  const [key, setKey] = useState('30');
  const [handle, setHandle] = useState('');
  const [list, setList] = useState('90, 40, 70, 10, 60, 20, 80, 30, 50');
  useEffect(() => { send({ op: 'reset' }); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const moved = useMemo(() => Array.from(new Set((data?.last.moves ?? []).flat())), [data]);
  return (
    <div className="grid xl:grid-cols-[360px_minmax(0,1fr)] gap-5">
      <Panel title="Operations">
        <div className="space-y-4">
          <Explain>
            <p>A complete binary tree stored in an array: parent(i) = ⌊(i − 1) / 2⌋, children 2i + 1 and 2i + 2. Every parent's key is at most its children's keys.</p>
            <p>Insert appends and sifts up; extract-min swaps the root with the last item and sifts down; both are O(log n). An index map from item to array position makes update-key and delete O(log n) as well. Build uses Floyd's bottom-up heapify in O(n).</p>
          </Explain>
          <div className="flex gap-2">
            <input className={`${inputCls} w-24`} value={key} onChange={(e) => setKey(e.target.value)} aria-label="Key" />
            <Button onClick={() => send({ op: 'push', key: +key })}>Insert</Button>
            <Button tone="primary" onClick={() => send({ op: 'pop' })}>Extract min</Button>
          </div>
          <div className="flex gap-2 items-end">
            <Field label="Item">
              <Select value={handle} onChange={setHandle} className="w-24">
                <option value="">Pick</option>
                {data?.array.map((a) => <option key={a.handle} value={a.handle}>#{a.handle}</option>)}
              </Select>
            </Field>
            <Button disabled={!handle} onClick={() => send({ op: 'update', handle: +handle, key: +key })}>Update key</Button>
            <Button disabled={!handle} onClick={() => { send({ op: 'remove', handle: +handle }); setHandle(''); }}>Delete</Button>
          </div>
          <Field label="Heapify a list (Floyd, O(n))">
            <input className={inputCls} value={list} onChange={(e) => setList(e.target.value)} />
          </Field>
          <div className="flex gap-2">
            <Button onClick={() => send({ op: 'build', keys: list.split(/[,\s]+/).filter(Boolean).map(Number) })}>Build heap</Button>
            <Button tone="ghost" onClick={() => send({ op: 'reset' })}>Reset</Button>
          </div>
          {err && <ErrorNote>{err}</ErrorNote>}
        </div>
      </Panel>
      <Panel title="Heap" aside={data && `${data.size} items, ${data.comparisons} comparisons, ${data.swaps} swaps in total`}>
        {data ? (
          <>
            <div className="text-[13px] mb-3 text-fg-2">
              Last operation: <Tag tone="signal">{data.last.op}</Tag>{' '}
              {data.last.handle !== undefined && <>item #{data.last.handle} </>}
              {data.last.key !== undefined && <>key {data.last.key} </>}
              {data.last.oldKey !== undefined && <>(was {data.last.oldKey}) </>}
              with {data.last.moves.length} swap{data.last.moves.length === 1 ? '' : 's'} and {data.last.comparisons} comparison{data.last.comparisons === 1 ? '' : 's'}.
            </div>
            <HeapTree items={data.array.map((a) => ({ label: `#${a.handle}`, key: a.key }))} moved={moved} height={320} />
          </>
        ) : <Spinner />}
      </Panel>
    </div>
  );
}

// ----------------------------------------------------------------- hash
interface HashState {
  chain: { buckets: string[][]; size: number; capacity: number; loadFactor: number; longestChain: number; collisions: number; probes: number; resizes: number };
  open: { slots: { key: string; state: number; home: number }[]; size: number; capacity: number; loadFactor: number; tombstones: number; collisions: number; probes: number; resizes: number };
  autoResize: boolean;
  hashFunction: string;
  last?: { op: string; key: string; hash: string; chainBucket: number; openHome: number; chainProbe: number[]; openProbe: number[]; found: boolean; chainCollision?: boolean; openCollision?: boolean };
  liveIndexes: { idIndexCapacity: number; idIndexLoad: number; idIndexLongestChain: number; ipIndexCapacity: number; ipIndexLoad: number };
}
function HashLab() {
  const { data, err, send } = useLab<HashState>('labHash');
  const [key, setKey] = useState('ESX-01');
  const [cap, setCap] = useState('8');
  const [auto, setAuto] = useState(false);
  useEffect(() => { send({ op: 'reset', capacity: 8, autoResize: false }); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const last = data?.last;
  return (
    <div className="space-y-5">
      <Panel>
        <div className="grid lg:grid-cols-[minmax(0,1fr)_auto] gap-5">
          <Explain>
            <p>Both tables use the polynomial hash <span className="mono text-fg">{data?.hashFunction}</span>. Two different keys that land in the same bucket are a collision.</p>
            <p><b className="text-fg">Separate chaining</b> keeps a linked list per bucket. <b className="text-fg">Open addressing</b> stores keys in the array itself and probes the next slot (linear probing). Deleting there leaves a tombstone so later probes still find displaced keys. When the load factor passes 0.75, the table doubles and rehashes every key.</p>
            {data && <p className="text-fg-3">Live indexes: the device-ID table has capacity {data.liveIndexes.idIndexCapacity} at load {data.liveIndexes.idIndexLoad.toFixed(2)} (longest chain {data.liveIndexes.idIndexLongestChain}); the IP table has capacity {data.liveIndexes.ipIndexCapacity} at load {data.liveIndexes.ipIndexLoad.toFixed(2)}.</p>}
          </Explain>
          <div className="space-y-2 min-w-[300px]">
            <div className="flex gap-2">
              <input className={`${inputCls} flex-1`} value={key} onChange={(e) => setKey(e.target.value)} aria-label="Key" />
            </div>
            <div className="flex gap-2">
              <Button tone="primary" onClick={() => send({ op: 'insert', key })}>Insert</Button>
              <Button onClick={() => send({ op: 'find', key })}>Find</Button>
              <Button onClick={() => send({ op: 'erase', key })}>Erase</Button>
            </div>
            <div className="flex gap-2 items-center text-[13px]">
              <Select value={cap} onChange={setCap} className="w-24 h-8">{[4, 8, 11, 16].map((c) => <option key={c}>{c}</option>)}</Select>
              <label className="flex items-center gap-1.5 text-fg-2"><input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} />Auto-resize</label>
              <Button size="sm" tone="ghost" onClick={() => send({ op: 'reset', capacity: +cap, autoResize: auto })}>Reset</Button>
            </div>
          </div>
        </div>
        {err && <div className="mt-3"><ErrorNote>{err}</ErrorNote></div>}
        {last && (
          <div className="mt-4 text-[13px] text-fg-2 rounded-[10px] bg-raised border border-hairline p-3">
            <span className="mono text-fg">{last.key}</span> hashes to {last.hash}. Chaining bucket {last.chainBucket}
            {last.chainCollision ? ' (collision: the bucket already had a chain)' : ''}; open-addressing home slot {last.openHome}
            {last.openProbe.length > 1 ? `, probed ${last.openProbe.join(' → ')}` : ''}{last.openCollision ? ' (collision resolved by linear probing)' : ''}.
            {last.op === 'find' && (last.found ? ' Found.' : ' Not present.')}
          </div>
        )}
      </Panel>
      {data && (
        <div className="grid lg:grid-cols-2 gap-5">
          <Panel title="Separate chaining" aside={`load ${data.chain.loadFactor.toFixed(2)}, ${data.chain.collisions} collisions, ${data.chain.resizes} resizes`}>
            <ol className="space-y-1">
              {data.chain.buckets.map((b, i) => (
                <li key={i} className={clsx('flex items-center gap-2 rounded px-1', last?.chainBucket === i && 'bg-signal/8')}>
                  <span className="w-7 text-right text-[11px] text-fg-3">[{i}]</span>
                  <div className="flex items-center gap-1 flex-wrap min-h-7 py-0.5">
                    {b.length === 0 && <span className="text-fg-3/50 text-[12px]">empty</span>}
                    {b.map((k, j) => (
                      <span key={k} className="flex items-center gap-1">
                        <span className={clsx('mono text-[11.5px] rounded border px-1.5 py-0.5', last?.chainBucket === i && last.chainProbe.includes(j) ? 'border-signal text-fg' : 'border-line text-fg-2', b.length > 1 && 'bg-warn/5')}>{k}</span>
                        {j < b.length - 1 && <span className="text-fg-3">→</span>}
                      </span>
                    ))}
                  </div>
                </li>
              ))}
            </ol>
            <div className="text-[11.5px] text-fg-3 mt-3">{data.chain.size} keys in {data.chain.capacity} buckets, longest chain {data.chain.longestChain}, {data.chain.probes} nodes inspected so far.</div>
          </Panel>
          <Panel title="Open addressing, linear probing" aside={`load ${data.open.loadFactor.toFixed(2)}, ${data.open.collisions} collisions, ${data.open.tombstones} tombstones`}>
            <ol className="grid grid-cols-4 sm:grid-cols-6 gap-1.5">
              {data.open.slots.map((s, i) => {
                const probed = last?.openProbe.includes(i);
                const displaced = s.state === 1 && s.home !== i;
                return (
                  <li key={i} className={clsx('rounded border p-1.5 min-h-[58px]', probed ? 'border-signal bg-signal/8' : 'border-line bg-ink-1')}>
                    <div className="text-[10px] text-fg-3">[{i}]</div>
                    {s.state === 0 && <div className="text-fg-3/50 text-[11px]">empty</div>}
                    {s.state === 2 && <div className="text-warn text-[11px]">tombstone</div>}
                    {s.state === 1 && (
                      <>
                        <div className="mono text-[11px] text-fg truncate" title={s.key}>{s.key}</div>
                        <div className={clsx('text-[10px]', displaced ? 'text-warn' : 'text-fg-3')}>home {s.home}{displaced ? ', displaced' : ''}</div>
                      </>
                    )}
                  </li>
                );
              })}
            </ol>
            <div className="text-[11.5px] text-fg-3 mt-3">{data.open.size} keys in {data.open.capacity} slots, {data.open.probes} slots inspected so far.</div>
          </Panel>
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ AVL
interface AvlNodeJ { key: number; height: number; balance: number; left: AvlNodeJ | null; right: AvlNodeJ | null }
interface AvlState { tree: AvlNodeJ | null; inorder: number[]; height: number; size: number; valid: boolean; totalRotations: number; last: { op: string; key?: number; rotations: { kind: string; pivot: string; during: string }[]; path?: number[]; found?: boolean; visited?: number } }
function toTree(n: AvlNodeJ | null, path: Set<number>): TreeNode | null {
  if (!n) return null;
  return {
    id: String(n.key), label: String(n.key), sub: `h${n.height} b${n.balance > 0 ? '+' : ''}${n.balance}`,
    tone: path.has(n.key) ? 'signal' : Math.abs(n.balance) === 1 ? 'warn' : 'muted',
    children: [toTree(n.left, path), toTree(n.right, path)],
  };
}
function AvlLab() {
  const { data, err, send } = useLab<AvlState>('labAvl');
  const [key, setKey] = useState('65');
  useEffect(() => { send({ op: 'reset' }); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const root = useMemo(() => (data ? toTree(data.tree, new Set(data.last.path ?? [])) : null), [data]);
  return (
    <div className="grid xl:grid-cols-[360px_minmax(0,1fr)] gap-5">
      <Panel title="Operations">
        <div className="space-y-4">
          <Explain>
            <p>A binary search tree that keeps |height(left) − height(right)| ≤ 1 at every node, so height stays O(log n). After an insert or delete, the first unbalanced ancestor is fixed by one of four cases:</p>
            <p><b className="text-fg">LL</b> right rotation, <b className="text-fg">RR</b> left rotation, <b className="text-fg">LR</b> left then right, <b className="text-fg">RL</b> right then left.</p>
            <p>In Sentinel the same template indexes device risk and CVSS severity, so the most dangerous items come first in an in-order walk.</p>
          </Explain>
          <div className="flex gap-2">
            <input className={`${inputCls} w-24`} value={key} onChange={(e) => setKey(e.target.value)} aria-label="Key" />
            <Button tone="primary" onClick={() => send({ op: 'insert', key: +key })}>Insert</Button>
            <Button onClick={() => send({ op: 'erase', key: +key })}>Delete</Button>
            <Button onClick={() => send({ op: 'find', key: +key })}>Find</Button>
          </div>
          <div className="flex gap-2 flex-wrap">
            <Button size="sm" onClick={() => send({ op: 'sequence', start: 81 })}>Insert 81 to 87 ascending</Button>
            <Button size="sm" tone="ghost" onClick={() => send({ op: 'reset' })}>Reset</Button>
            <Button size="sm" tone="ghost" onClick={() => send({ op: 'reset', seed: false })}>Empty tree</Button>
          </div>
          <p className="text-[11.5px] text-fg-3">Insert 10 then 15 for a left-right (LR) case, 25 then 22 for right-left (RL), or the ascending run for repeated RR rotations. A plain BST would turn that run into a linked list.</p>
          {err && <ErrorNote>{err}</ErrorNote>}
        </div>
      </Panel>
      <Panel title="Tree" aside={data && <>{data.size} keys, height {data.height}, {data.totalRotations} rotations <Tag tone={data.valid ? 'ok' : 'crit'}>{data.valid ? 'balanced, valid BST' : 'invalid'}</Tag></>}>
        {data ? (
          <>
            <div className="text-[13px] text-fg-2 mb-3 min-h-6">
              {data.last.op === 'find' && (data.last.found ? `Found ${data.last.key} after visiting ${data.last.visited} nodes.` : `${data.last.key} is not in the tree (${data.last.visited} nodes visited).`)}
              {data.last.rotations.length > 0 ? (
                <span className="flex flex-wrap gap-1.5 items-center">Rotations: {data.last.rotations.map((r, i) => <Tag key={i} tone="violet">{r.kind} at {r.pivot}</Tag>)}</span>
              ) : data.last.op !== 'find' && data.last.op !== 'state' && data.last.op !== 'reset' ? 'No rotation needed: every balance factor stayed within ±1.' : null}
            </div>
            <TreeView root={root} />
            <div className="mt-3 text-[12px] text-fg-3">In-order: <span className="mono text-fg-2">{data.inorder.join(', ')}</span></div>
            <div className="mt-1 text-[11.5px] text-fg-3">Labels show height (h) and balance factor (b). Amber nodes lean by one level; highlighted nodes are on the last search path.</div>
          </>
        ) : <Spinner />}
      </Panel>
    </div>
  );
}

// ----------------------------------------------------------------- trie
interface TrieNodeJ { ch: string; end: boolean; count: number; children: TrieNodeJ[] }
interface TrieState { tree: TrieNodeJ; nodes: number; words: number; bytesPerNode: number; liveNodes: number; liveWords: number; last: { op: string; prefix: string; suggestions: string[]; nodesVisited: number; matchedLength: number; countWithPrefix: number; changed?: boolean; word?: string } }
function trieTree(n: TrieNodeJ, prefix: string, path: string, idp = 'r'): TreeNode {
  const here = idp === 'r' ? '' : prefix;
  const onPath = path.startsWith(here) && here.length > 0;
  return {
    id: idp, label: n.ch === '*' ? '·' : n.ch, sub: n.end ? 'end' : undefined,
    tone: onPath ? 'signal' : n.end ? 'ok' : 'muted',
    children: n.children.map((c, i) => trieTree(c, here + c.ch, path, `${idp}-${i}`)),
  };
}
function TrieLab() {
  const { data, err, send } = useLab<TrieState>('labTrie');
  const [word, setWord] = useState('db-backup');
  const [prefix, setPrefix] = useState('d');
  useEffect(() => { send({ op: 'reset', prefix: 'd' }); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const matched = data ? data.last.prefix.slice(0, data.last.matchedLength) : '';
  const root = useMemo(() => (data ? trieTree(data.tree, '', matched) : null), [data, matched]);
  return (
    <div className="grid xl:grid-cols-[360px_minmax(0,1fr)] gap-5">
      <Panel title="Operations">
        <div className="space-y-4">
          <Explain>
            <p>Each node has 41 child slots (a to z, 0 to 9, '.', '-', '_', ':' and space), so following a character is one array index. Finding a prefix of length L costs O(L) however many words are stored.</p>
            <p>Every node counts the words below it, so "how many indicators start with 10.20." is also O(L). The live trie behind the search bar indexes {data?.liveWords ?? '…'} terms in {data?.liveNodes ?? '…'} nodes.</p>
          </Explain>
          <Field label="Word">
            <div className="flex gap-2">
              <input className={`${inputCls} flex-1`} value={word} onChange={(e) => setWord(e.target.value)} />
              <Button tone="primary" onClick={() => send({ op: 'insert', word, prefix })}>Insert</Button>
              <Button onClick={() => send({ op: 'erase', word, prefix })}>Erase</Button>
            </div>
          </Field>
          <Field label="Prefix search">
            <input className={inputCls} value={prefix} onChange={(e) => { setPrefix(e.target.value); send({ op: 'search', word: e.target.value }); }} />
          </Field>
          <Button size="sm" tone="ghost" onClick={() => send({ op: 'reset', prefix })}>Reset</Button>
          {err && <ErrorNote>{err}</ErrorNote>}
          {data && (
            <div className="rounded-[10px] bg-raised border border-hairline p-3 text-[12.5px] space-y-1.5">
              <div className="text-fg-2">Prefix “{data.last.prefix}”: {data.last.countWithPrefix} word{data.last.countWithPrefix === 1 ? '' : 's'}, {data.last.nodesVisited} nodes visited.</div>
              {data.last.matchedLength < data.last.prefix.length && <div className="text-warn">No word continues past “{matched}”, so the search stops early.</div>}
              <div className="flex flex-wrap gap-1">{data.last.suggestions.map((s) => <Tag key={s} tone="signal" className="mono">{s}</Tag>)}</div>
            </div>
          )}
        </div>
      </Panel>
      <Panel title="Trie" aside={data && `${data.words} words, ${data.nodes} nodes, ${data.bytesPerNode} bytes per node`}>
        {data ? <TreeView root={root} binary={false} nodeR={12} height={420} /> : <Spinner />}
        <div className="mt-2 text-[11.5px] text-fg-3">Green nodes end a word; highlighted nodes are the matched prefix path.</div>
      </Panel>
    </div>
  );
}

// --------------------------------------------------------------- matrix
interface MatrixState {
  vertices: number; edges: number; density: number; listBytes: number; matrixBytes: number; source: string;
  listWork: number; matrixWork: number; listMicros: number; matrixMicros: number; floydMicros: number;
  floyd: { rows: string[]; cols: string[]; probability: number[][] };
  excerptIds: string[]; excerpt: number[][];
}
function MatrixLab() {
  const { data, err, send } = useLab<MatrixState>('labMatrix');
  useEffect(() => { send({}); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  if (err) return <ErrorNote>{err}</ErrorNote>;
  if (!data) return <Spinner />;
  return (
    <div className="space-y-5">
      <Panel>
        <Explain>
          <p>An adjacency matrix answers “is there an edge u → v?” in O(1) but costs V² memory, and BFS must scan a whole row per vertex: O(V²). The network is sparse ({data.edges} edges out of {data.vertices * (data.vertices - 1)} possible, density {(data.density * 100).toFixed(1)}%), which is why Sentinel's primary model is the adjacency list. The matrix is still the natural home for Floyd–Warshall all-pairs shortest paths, O(V³).</p>
        </Explain>
      </Panel>
      <div className="grid md:grid-cols-3 gap-5">
        <Panel title="Memory">
          <div className="space-y-3 text-[13px]">
            <div><div className="flex justify-between"><span>Adjacency list</span><span>{(data.listBytes / 1024).toFixed(1)} KB</span></div><Bar value={data.listBytes} max={data.matrixBytes} /></div>
            <div><div className="flex justify-between"><span>Adjacency matrix</span><span>{(data.matrixBytes / 1024).toFixed(1)} KB</span></div><Bar value={data.matrixBytes} max={data.matrixBytes} tone="warn" /></div>
          </div>
        </Panel>
        <Panel title={`BFS from ${data.source}`}>
          <div className="space-y-3 text-[13px]">
            <div><div className="flex justify-between"><span>List: edges examined</span><span>{data.listWork}</span></div><Bar value={data.listWork} max={Math.max(data.listWork, data.matrixWork)} /></div>
            <div><div className="flex justify-between"><span>Matrix: cells scanned</span><span>{data.matrixWork}</span></div><Bar value={data.matrixWork} max={Math.max(data.listWork, data.matrixWork)} tone="warn" /></div>
            <div className="text-[12px] text-fg-3">Average time: list {us(data.listMicros)}, matrix {us(data.matrixMicros)} (300 runs).</div>
          </div>
        </Panel>
        <Panel title="Floyd–Warshall">
          <div className="text-[13px] text-fg-2">All-pairs cheapest cost for {data.vertices} vertices computed in {us(data.floydMicros)}. The table below turns those costs into likelihoods from each entry point to each crown jewel.</div>
        </Panel>
      </div>
      <Panel title="Entry point to crown jewel likelihood" aside="exp(−cost) from Floyd–Warshall">
        <div className="overflow-x-auto">
          <table className="text-[12px]">
            <thead><tr><th />{data.floyd.cols.map((c) => <th key={c} className="font-normal text-fg-3 px-1.5 pb-2 mono text-[10.5px] whitespace-nowrap">{c}</th>)}</tr></thead>
            <tbody>
              {data.floyd.rows.map((r, i) => (
                <tr key={r}>
                  <td className="mono text-[11px] text-fg-2 pr-3 whitespace-nowrap">{r}</td>
                  {data.floyd.probability[i].map((p, j) => (
                    <td key={j} className="p-0.5">
                      <div className="w-[72px] h-8 rounded grid place-items-center text-[11px]" style={{ background: heatFill(p), color: p > 0.5 ? LIGHT.surface : LIGHT.headline }}>
                        {p === 0 ? '–' : `${(p * 100).toFixed(p < 0.1 ? 1 : 0)}%`}
                      </div>
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
      <Panel title="Matrix excerpt (first 14 vertices)">
        <div className="overflow-x-auto">
          <table className="text-[10.5px] mono">
            <thead><tr><th />{data.excerptIds.map((id) => <th key={id} className="font-normal text-fg-3 px-0.5 align-bottom"><div className="[writing-mode:vertical-rl] rotate-180 h-24 text-left">{id}</div></th>)}</tr></thead>
            <tbody>
              {data.excerpt.map((row, i) => (
                <tr key={i}>
                  <td className="pr-2 text-fg-3 whitespace-nowrap">{data.excerptIds[i]}</td>
                  {row.map((v, j) => <td key={j} className={clsx('size-6 text-center border border-line-soft', v ? 'bg-signal/25 text-fg' : 'text-fg-3/40')}>{v}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

// ---------------------------------------------------------------- bench
interface BenchRow { group: string; name: string; custom: boolean; micros: number; nsPerOp: number; ops: string; complexity: string }
function BenchLab() {
  const [n, setN] = useState('20000');
  const [data, setData] = useState<{ n: number; results: BenchRow[]; note: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const runBench = async () => {
    setBusy(true);
    try { setData(await call('benchmark', { n: +n })); setErr(null); } catch (e) { setErr((e as Error).message); }
    setBusy(false);
  };
  const groups = data ? Array.from(new Set(data.results.map((r) => r.group))) : [];
  return (
    <div className="space-y-5">
      <Panel>
        <div className="flex flex-wrap items-center gap-3">
          <Explain><p>Times each custom structure against its C++ standard-library counterpart on the same deterministic inputs (fixed seed 42). The goal is not to beat the library; it is to show the implementations have the expected complexity and sensible constants.</p></Explain>
          <div className="flex gap-2 items-center ml-auto">
            <Select value={n} onChange={setN} className="w-[130px]">{['5000', '20000', '100000'].map((v) => <option key={v} value={v}>n = {Number(v).toLocaleString()}</option>)}</Select>
            <Button tone="primary" onClick={runBench} disabled={busy}><Play className="size-4" />{busy ? 'Running' : 'Run benchmark'}</Button>
          </div>
        </div>
        {err && <div className="mt-3"><ErrorNote>{err}</ErrorNote></div>}
      </Panel>
      {!data && !busy && <div className="text-fg-3 text-[13px]">Choose a size and run the benchmark. It takes about a second.</div>}
      {busy && <Spinner label="Benchmarking in the C++ engine" />}
      {data && (
        <div className="grid lg:grid-cols-2 gap-5">
          {groups.map((g) => {
            const rows = data.results.filter((r) => r.group === g);
            const max = Math.max(...rows.map((r) => r.micros));
            return (
              <Panel key={g} title={g} aside={rows[0].complexity}>
                <ul className="space-y-3">
                  {rows.map((r) => (
                    <li key={r.name}>
                      <div className="flex justify-between gap-2 text-[13px]"><span className={r.custom ? 'text-headline font-medium' : 'text-fg-2'}>{r.name}</span><span className="mono">{us(r.micros)}</span></div>
                      <Bar value={r.micros} max={max} tone={r.custom ? 'signal' : 'fg-3'} className="mt-1" />
                      <div className="text-[11.5px] text-fg-3 mt-0.5">{r.ops}{g !== 'Prefix search' && `, ${r.nsPerOp.toFixed(0)} ns per element`}</div>
                    </li>
                  ))}
                </ul>
              </Panel>
            );
          })}
          <div className="lg:col-span-2 text-[11.5px] text-fg-3">{data.note}</div>
        </div>
      )}
    </div>
  );
}

// ----------------------------------------------------------- complexity
function ComplexityLab() {
  const [rows, setRows] = useState<{ structure: string; operation: string; time: string; space: string; usedFor: string }[] | null>(null);
  useEffect(() => { call<{ rows: typeof rows }>('complexity').then((r) => setRows(r.rows)).catch(() => setRows([])); }, []);
  if (!rows) return <Spinner />;
  return (
    <Panel title="Complexity of every structure as implemented" pad={false}>
      <div className="overflow-x-auto">
        <table className="w-full text-[13px] min-w-[760px]">
          <thead><tr className="text-fg-3 text-[12px] text-left"><th className="font-medium px-5 pb-2">Structure</th><th className="font-medium pb-2">Operation</th><th className="font-medium pb-2">Time</th><th className="font-medium pb-2">Space</th><th className="font-medium pb-2 pr-5">Used for</th></tr></thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i} className="border-t hairline">
                <td className="px-5 py-2.5 text-headline">{r.structure}</td>
                <td className="py-2 text-fg-2">{r.operation}</td>
                <td className="py-2 mono text-primary">{r.time}</td>
                <td className="py-2 mono text-fg-2">{r.space}</td>
                <td className="py-2 pr-5 text-fg-2">{r.usedFor}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}
