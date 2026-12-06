# API reference

Every command goes through the bridge as `POST /api/<command>` with a JSON body of arguments (or `GET` with query parameters). Responses:

```json
{ "ok": true,  "result": { ... }, "micros": 812 }
{ "ok": false, "error": "no device matches 'X'" }
```

`micros` is the time the engine spent on the command. `GET /api/health` pings the engine. Device arguments accept a device ID, IP address or hostname; all three are resolved through the hash indexes.

## Scenarios and topology

| Command | Arguments | Returns |
|---|---|---|
| `scenarios` | – | the three demonstration scenarios with steps and expected results |
| `loadScenario` | `id`: `A`, `B` or `C` | rebuilds the deterministic network from the seed |
| `topology` | – | segments, devices (position, risk, max CVSS, status), connections (protocol, technique, p, cost, enabled), protocol table |
| `device` | `id` | details, vulnerabilities, incoming/outgoing connections, risk breakdown, hash-lookup trace |
| `lookup` | `key` | probe traces in the ID, IP and hostname hash tables |
| `search` | `prefix`, `limit` | trie autocomplete results, nodes visited, count with prefix |
| `addDevice` | `id`, `name`, `ip`, `hostname`, `type`, `segment`, `criticality`, `exposure` | the new device (duplicate ID or IP is rejected) |
| `removeDevice` | `id` | vertex and incident edges deleted, indexes updated |
| `addConnection` | `from`, `to`, `protocol` | the new directed edge |
| `removeConnection` | `from`, `to` | edge deleted |
| `setConnectionEnabled` | `from`, `to`, `enabled` | recorded as an undoable intervention |
| `updateDevice` | `id`, `x`, `y` | stores a dragged node position |

## Investigation

| Command | Arguments | Returns |
|---|---|---|
| `setCompromised` | `id`, `value` | marks or clears a simulated compromise |
| `investigate` | optional `source` | the full pipeline: lookup, BFS, DFS, Dijkstra, paths, heap trace, queue, vulnerability queue, AVL rotations, classification, metrics, blast radius, narrative |
| `traverse` | `algo`: `bfs`, `dfs` or `dijkstra`; `source` | ordered steps for animation, plus counters |
| `comparePaths` | `source`, `target` | fewest-hop (BFS), most probable (Dijkstra) and highest-exposure (DFS) routes, the top 8 alternatives, and the path count |
| `reachers` | `target` | reverse reachability on the transposed graph: every device that can reach the target, entry points, per-segment counts |
| `blastRadius` | – | hop layers with likelihoods, segments, crown-jewel reachability |
| `vulnerabilities` | `minCvss`, `maxCvss`, `includePatched` | records from the AVL range query with priority contributions |
| `riskIndex` | `minScore`, `maxScore` | AVL range of devices plus the tree structure |
| `explain` | `id` | risk breakdown and explanation sentences |
| `chokePoints` | – | measured node, edge and patch recommendations ranked by the heap |
| `ask` | `question` | deterministic rule-based answer (intent, lines, data) |

## What-if simulator

| Command | Arguments |
|---|---|
| `intervene` | `type` plus its fields: `patch` (`vuln`, optional `device`), `isolate` (`device`), `blockProtocol` (`fromSegment`, `toSegment`, `protocol`), `addFirewall` (`segment`), `harden` (`device`), `disableConnection` or `enableConnection` (`from`, `to`), `setCriticality` (`device`, `value`) |
| `undo` | – (pops the intervention stack) |
| `simulator` | – (current vs baseline metrics, crown-jewel likelihoods, stack contents) |
| `setBaseline` | – |

## Reports and history

| Command | Returns |
|---|---|
| `report` | disclaimer, metrics, baseline, narrative, paths, queue, recommendations with measured effects, interventions, timeline |
| `events` | the investigation timeline (doubly linked list) |
| `overview` | Command-centre figures: health, exposure indexes, vulnerability counts, segment summary, top risks (AVL), recent events |

## DSA laboratory

| Command | Arguments |
|---|---|
| `labHash` | `op`: `reset` (`capacity`, `autoResize`), `insert`, `find`, `erase` (`key`) |
| `labAvl` | `op`: `reset` (`seed`), `insert`, `erase`, `find` (`key`), `sequence` (`start`) |
| `labHeap` | `op`: `reset`, `push` (`key`), `pop`, `update` (`handle`, `key`), `remove` (`handle`), `build` (`keys`) |
| `labTrie` | `op`: `reset`, `insert`, `erase` (`word`), `search` (`word` as the prefix) |
| `labMatrix` | – (list vs matrix memory and BFS work, Floyd–Warshall matrix) |
| `benchmark` | `n` (1,000 to 200,000) |
| `complexity` | – |

## Engine protocol (stdin/stdout)

```
→ {"id":1,"cmd":"comparePaths","args":{"source":"INTERNET","target":"DB-CUST-01"}}
← {"id":1,"ok":true,"result":{...},"micros":412}
```

On start, the engine prints `{"ready":true,...}`. The command `quit` ends the process.
