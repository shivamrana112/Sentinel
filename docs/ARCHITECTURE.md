# Architecture

```
┌──────────────────────────── web/ (React 19 + TypeScript + Vite) ────────────────────────────┐
│ Command centre │ Topology │ Investigation │ Vulnerabilities │ Simulator │ DSA lab │ Reports │
│ store.tsx caches engine answers; NetworkCanvas (SVG) draws positions, states and overlays    │
└───────────────────────────────────────────┬─────────────────────────────────────────────────┘
                                            │ POST /api/<command>  {args}
┌───────────────────────────────────────────▼─────────────────────────────────────────────────┐
│ server/index.mjs: Node http, allow-listed commands, static files, engine supervision        │
└───────────────────────────────────────────┬─────────────────────────────────────────────────┘
                                            │ stdin/stdout, one JSON object per line
┌───────────────────────────────────────────▼─────────────────────────────────────────────────┐
│ engine/ (C++17) main.cpp: protocol loop  →  Engine::handle(cmd, args)                       │
│                                                                                             │
│  dataset.cpp   deterministic network, vulnerability catalogue, scenarios                    │
│  engine.cpp    state, indexes, edge weighting, risk scoring, topology editing, timeline     │
│  analysis.cpp  investigation pipeline, path comparison, reachers, blast radius,             │
│                choke points, what-if + undo, report, overview, Ask Sentinel                 │
│  lab.cpp       DSA lab sandboxes, adjacency matrix, benchmarks, complexity table            │
│                                                                                             │
│  graph · min_heap · hash_table · avl_tree · trie · linear (queue, stack, list) · json       │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Responsibilities

| Layer | Owns | Never does |
|---|---|---|
| C++ engine | All state, every data structure, every algorithm, scoring, explanations | Networking, UI |
| Node bridge | HTTP, request validation (command allow-list, body size, JSON), restart on crash | Any analysis |
| Web UI | Layout, interaction, animation of engine traces | Computing findings or scores |

## Investigation pipeline (`Engine::investigate`)

1. **Hash lookup**: resolve each compromised device through `idIndex_` (separate chaining) and record bucket and comparisons.
2. **BFS** (multi-source) gives the reachable set, hop layers and parents.
3. **DFS** from the first source gives the discovery order and back edges; `findCycle` returns one example cycle.
4. **Dijkstra** (multi-source) gives the most probable path to every crown jewel. Each path also gets a **DFS census** of alternative simple paths.
5. **Vulnerability records** on reachable devices are loaded into a heap with **Floyd heapify**, and the top 10 are extracted.
6. **Min-heap queue**: reachable devices are pushed with key `100 − risk`, then extract-min ×12. Every swap is recorded for the UI replay.
7. **AVL update**: the risk index is re-keyed and the rotations are recorded.
8. **Classification**: confirmed (simulated) compromise, potentially reachable, vulnerable and reachable, critical assets exposed.
9. **Narrative**: deterministic sentences built from the results above. Timeline events are appended to the doubly linked list.

## Edge weighting

`Engine::recomputeEdge` runs whenever a vulnerability is patched or a device is hardened, so every algorithm sees current weights:

```
p  = baseP(protocol)                         // e.g. SMB 0.50, RDP 0.45, LDAP 0.25, CRED 0.75
p  = 1 − (1 − p)(1 − 0.9·cvss/10)            // best open vuln on the target over that protocol
p *= 0.5   if target.hardened                // MFA + EDR
p *= 0.6   if edge.inspected                 // crosses a newly added inspection firewall
cost = −ln(clamp(p, 0.01, 0.99))
```

## What-if and undo

`applyIntervention` mutates the model (connections disabled, vulnerability records patched, device status, criticality, or a new firewall vertex plus inspected edges), recomputes the weights, re-keys the AVL index and pushes an `UndoRecord` onto the `LinkedStack`. `undoIntervention` pops the record and inverts exactly the recorded changes. The baseline metrics are captured when a scenario loads (or on demand), and the simulator compares the current metrics with them.

## Determinism

- SplitMix64 PRNG with the fixed seed `0x5E471E1` for generated workstations and their weaknesses.
- Edge lists keep insertion order; heap ties break by handle; sorting ties break by id.
- The test `engine_deterministic_dataset` checks that two engines produce byte-identical topology, and `engine_scenario_a_investigation` checks that repeated investigations produce identical paths.

## Error handling

- The engine throws `EngineError` with a user-facing message ("no device matches 'X'", "connection already exists", "the open-addressing table is full…"). `main.cpp` turns it into `{ok:false, error}`.
- The bridge returns 404 for unknown commands, 400 for invalid JSON or engine errors, and 503 if the engine binary is missing. It restarts the engine up to 5 times if it exits.
- The UI shows errors as toasts or inline notes and every page has an empty state, so no control fails silently.
