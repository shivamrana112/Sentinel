# Demonstration guide (about 10 minutes)

Start Sentinel with `node server/index.mjs` and open http://localhost:8787. Use the scenario selector in the top bar to switch scenarios; each load rebuilds the same network from the fixed seed.

## 1. Command centre (1 min)

- Scenario A is loaded: **WS-FIN-01** (a finance clerk who opened a malicious invoice) is marked as a *simulated* compromise.
- Point out the health dial and its formula, the blast-radius map, the risk index (in-order walk of the AVL tree) and the demonstration scenario cards.

## 2. Investigation: Scenario A (3 min)

Click **Run investigation**.

1. **Pipeline strip**: each stage is a real operation with its own counts: hash bucket and comparisons, BFS edges examined, DFS back edges (the DC-01 ⇄ DC-02 replication cycle), Dijkstra relaxations and decrease-keys, heapify comparisons, heap swaps, AVL rotations.
2. **Figures**: 27 reachable devices, 7 crown jewels exposed, 838 simple paths (DFS census, ≤ 6 hops).
3. **Attack paths**: WS-FIN-01 → DB-FIN-01 in one SQL hop (81%, default database service account). WS-FIN-01 → FILE-SRV-01 (EternalBlue) → DC-01 (PrintNightmare), 80%. Click **Show on map** to see the animated route.
4. **Path comparison**: shortest, most probable and highest-exposure routes side by side. Explain that hop count, cost (−ln p) and risk are different measures.
5. **Investigation queue**: step through the heap trace (insert = sift-up, extract-min = sift-down). Open a ranked device to show its six-factor risk breakdown.

## 3. Topology (1.5 min)

- Drag a node, zoom and pan, filter by segment.
- Select DC-01: the side panel shows the hash-table lookup (bucket and chain position), the risk formula with contributions, its vulnerabilities and its connections.
- **Animate BFS**, then **DFS**, then **Dijkstra** from the selected node. Note the queue, stack and heap captions and the back-edge warning.

## 4. Scenario B: exposed database (1.5 min)

Switch to Scenario B and open **Investigation**.

- *Who could reach this asset?* runs BFS and Dijkstra on the **transposed graph**: 38 devices can reach DB-CUST-01. The customer portal (Log4Shell) and MOVEit are one-hop entry points (80.5%).
- Click **Investigate from here** on WEB-PORTAL-01 to run the full pipeline from that entry point.

## 5. Scenario C: security intervention (2 min)

Switch to Scenario C (the attacker starts from `INTERNET`), run the investigation, then open the **What-if simulator**.

- Baseline: 948 paths to crown jewels, exposure index 53.0.
- Apply: patch CVE-2021-26855 (ProxyLogon), patch CVE-2021-44228 (Log4Shell), add the firewall rule "block SMB from CORP to SRV", and isolate JUMP-01.
- Result: 439 paths, exposure index 43.1. The crown-jewel likelihood bars drop.
- **Recommended interventions** are measured, not guessed: each candidate is removed virtually, BFS or Dijkstra is re-run, and the results are ranked with the min-heap.
- Press **Undo** four times: the stack pops in reverse order and the metrics return exactly to the baseline.

## 6. DSA laboratory (1.5 min)

- **Hash tables**: insert `ESX-01`, which collides in bucket 4 (chain length 3) and is probed 4 → 5 → 6 in open addressing. Erase a key to show a tombstone.
- **AVL tree**: press *Insert 81 to 87 ascending* to show a cascade of RR rotations. Insert 10 then 15 for an LR case, or 25 then 22 for an RL case.
- **Min-heap**: extract min, update a key, heapify a list.
- **Trie**: type a prefix; a missing prefix stops early.
- **List vs matrix** and **Benchmarks**: measured evidence for the complexity table.

## 7. Reports (30 s)

Open **Reports and history**: the report with measured recommendations, Markdown/JSON export and print-to-PDF. Replay the timeline, which steps in O(1) because it is a doubly linked list.

## Likely viva questions

- *Why −ln(p)?* Costs add while likelihoods multiply, so the cheapest path is the most probable one, and all costs are non-negative, so Dijkstra is valid.
- *Why not just use BFS?* BFS minimises hops, not difficulty. Path comparison shows cases where they disagree.
- *Why an indexed heap?* Dijkstra and priority updates need decrease-key in O(log n), which requires knowing where each item sits in the array.
- *Why tombstones?* Emptying a slot would break the probe sequence of keys inserted after a collision.
- *Why AVL instead of a sorted array?* Scores change after every intervention, so inserts and deletes must be O(log n), and range queries O(log n + k).
- *Is path enumeration polynomial?* No. It is exponential in the worst case, so it is capped by depth and count, and the cap is reported.
