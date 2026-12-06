# Data structures and algorithms in Sentinel

Every structure here is implemented from scratch in `engine/include/sentinel/` and `engine/src/`. STL containers appear only as auxiliary storage: a `std::vector` holds the list heads, result lists and JSON. No graded structure is a wrapper around an STL container.

For each structure this page covers why it was chosen, how it works, its complexity as implemented, and where the product uses it.

---

## 1. Graph: adjacency list (`graph.hpp`, `graph.cpp`)

**Model.** Vertex = device. A directed edge `u → v` means "an attacker controlling u could attempt to move to v" over a protocol (RDP, SMB, SQL, …). Each edge stores `cost`, a `tag` (the engine's connection record id) and an `enabled` flag.

**Representation.** `slots_[v]` holds `{alive, head}`, where `head` points to a singly linked list of `Edge` nodes. Edges are appended at the tail, so neighbour order equals declaration order. That makes the traversal order deterministic.

**Why a list, not a matrix.** The network is sparse: 45 vertices and 152 edges, about 7.7% density. A list uses O(V + E) memory, and BFS touches only real edges. The DSA Lab measures this: from WS-FIN-01, BFS examines 95 edges in the list but scans 1,260 matrix cells (28 visited rows × 45 columns).

| Operation | Complexity | Notes |
|---|---|---|
| addVertex | O(1) amortised | new slot appended |
| addEdge(u, v) | O(out-degree u) | duplicate check walks u's list |
| removeEdge(u, v) | O(out-degree u) | unlink from list |
| removeVertex(v) | O(V + E) | must delete incoming edges in every list |
| transposeInto | O(V + E) | used for reverse reachability |

**Stable IDs.** A removed vertex leaves a dead slot. Renumbering would invalidate the hash indexes, trie payloads and AVL records that store vertex ids.

**Dynamic updates.** Disabling an edge flips `enabled`. Traversals skip disabled edges, so a firewall rule takes effect immediately, and undo is O(1).

## 2. Breadth-first search (`bfs`)

Uses the custom **CircularQueue** (a ring buffer that doubles when full). It is multi-source: every compromised device starts at hop 0.

- **Blast radius**: everything BFS reaches is potentially reachable, and `hops[v]` gives the concentric layers drawn in the Investigation view.
- **Fewest-hop path**: the parent pointers reconstruct the minimum-hop route ("Fewest hops" in path comparison).
- **Reverse reachability** (Scenario B): BFS on the transposed graph from the database lists every device that can reach it.
- **Downstream factor** of the risk score: one BFS per device gives the share of the network that device can reach.

Complexity O(V + E) time, O(V) space. Each vertex is enqueued at most once because it is marked when discovered, and each edge is examined once, when its tail is dequeued.

## 3. Depth-first search (`dfs`, `findCycle`, `enumeratePaths`)

`dfs` is iterative, using the custom **LinkedStack** of frames `(vertex, next edge)`. Pushing the frame back with `next = e->next` before descending reproduces recursion exactly, without risking stack overflow.

- **Colouring** (white, grey, black): an edge to a grey vertex is a **back edge**, which means a directed cycle. Sentinel reports the DC-01 ⇄ DC-02 replication loop as a trust cycle.
- **Simple-path census** (`enumeratePaths`): backtracking DFS with an `onPath` marker and a hop limit. It counts *all* routes to each crown jewel ("838 simple paths"). That shows why fixing only the Dijkstra route is not enough. The worst case is exponential, so it is bounded by depth (6 or 8) and a count cap (5,000 per pair, or 20,000 in comparisons), and reports `truncated`.
- **Highest-exposure route**: among the enumerated paths, the one that touches the most total open-vulnerability severity.

Complexity: traversal O(V + E). Enumeration is O(b^k) for branching factor b and depth k, kept practical by the caps.

## 4. Dijkstra (`dijkstra`)

Uses the **IndexedMinHeap** with decrease-key, and is multi-source.

**Why it is correct here.** Edge cost is `−ln p` with p in (0, 1], so every cost is ≥ 0 (`addEdge` rejects negative weights). The cost of a path is `−ln(p1·p2·…·pk)`, so the minimum-cost path is the maximum-probability path, and `exp(−cost)` is the path likelihood shown in the UI.

**Complexity.** Each vertex is pushed once and popped once (O(V log V)). Each edge causes at most one decrease-key (O(E log V)), giving O((V + E) log V). The engine reports relaxations, decrease-keys and heap comparisons for every run.

Ties are broken by vertex id inside the heap, so equal-cost paths always resolve the same way (unit test `graph_dijkstra_equal_costs_deterministic`).

## 5. Indexed binary min-heap (`min_heap.hpp`)

Stored as an array `heap_[0..n−1]`, with parent `(i−1)/2` and children `2i+1` and `2i+2`. Two extra arrays make it *indexed*: `pos_[handle]` (where each item sits) and `key_[handle]`.

| Operation | Complexity | How |
|---|---|---|
| push | O(log n) | append, sift up |
| pop (extract-min) | O(log n) | swap root with last, shrink, sift down |
| updateKey | O(log n) | sift up if decreased, sift down if increased |
| remove(handle) | O(log n) | swap with last, then sift up and down |
| build (heapify) | O(n) | Floyd: sift down from n/2 − 1 down to 0 |
| top, contains, keyOf | O(1) | |

Invariant: `key(heap[i]) ≤ key(children)`, with ties broken by the smaller handle (deterministic).

**Uses in the product**

1. Dijkstra frontier (decrease-key).
2. **Investigation queue**: reachable devices are inserted with key `100 − risk`, so extract-min yields the most urgent target. The UI replays the recorded swap log step by step.
3. **Vulnerability queue**: all open records on reachable devices are loaded at once with `build` (Floyd heapify, O(n)), then the top 10 are extracted.
4. **Choke-point and patch ranking**: candidates are keyed by negative benefit.

## 6. Hash tables (`hash_table.hpp`, `hash_table.cpp`)

Hash function: polynomial rolling hash `h(s) = Σ s[i]·31^(n−1−i) mod 2^64`, with bucket `h mod capacity`.

**Separate chaining** (`ChainedHashTable`) is an array of singly linked lists. Insert pushes to the chain head after a duplicate check. When the load factor exceeds 0.75, the bucket array doubles and existing nodes are re-linked (no node is reallocated). It indexes device IDs and hostnames.

**Open addressing** (`OpenAddressingHashTable`) uses linear probing over an array of slots in three states: Empty, Occupied, Deleted. Deletion writes a **tombstone**: emptying the slot would cut the probe chain of keys displaced past it. Inserts reuse the first tombstone they pass. Tombstones count toward the load factor, and rehashing drops them. It indexes IP addresses.

| Operation | Average | Worst |
|---|---|---|
| insert / find / erase | O(1) at bounded load factor | O(n) when every key collides |
| resize | O(n), amortised O(1) per insert because capacity doubles | |

**Why hashing.** Every investigation starts by resolving an identifier (device ID, IP or hostname) to a vertex. The lookup trace (bucket, comparisons) is shown in the device panel and as step 1 of the investigation pipeline. The DSA Lab places colliding keys in both tables side by side: `DC-02`/`JUMP-01` and `WS-FIN-01`/`DB-CUST-01` collide at capacity 8.

## 7. AVL tree (`avl_tree.hpp`)

A template BST that stores a height in each node. After every insert or erase, `rebalance` runs on the way back up the recursion:

| Case | Condition at node z | Fix |
|---|---|---|
| LL | bf(z) > 1 and bf(z.left) ≥ 0 | right rotation |
| LR | bf(z) > 1 and bf(z.left) < 0 | left-rotate z.left, then right-rotate z |
| RR | bf(z) < −1 and bf(z.right) ≤ 0 | left rotation |
| RL | bf(z) < −1 and bf(z.right) > 0 | right-rotate z.right, then left-rotate z |

Deleting a node with two children copies the in-order successor into it, then deletes the successor from the right subtree.

Height ≤ 1.44 log₂(n + 2), so insert, erase and find are O(log n). The unit test checks the bound after 2,000 random operations and verifies the BST order, stored heights and |bf| ≤ 1 with `validate()`.

**Uses in the product**

- **Device risk index**: key `(risk desc, id)`. An investigation re-keys changed scores (erase old key, insert new key) and reports the rotations performed. An in-order walk gives the ranked list. `firstK` gives the top-k in O(log n + k).
- **Vulnerability severity index**: key `(CVSS desc, record)`. The severity band filters on the Vulnerabilities page are **range queries** (O(log n + k)), and the page shows how many keys the range visited.

## 8. Trie (`trie.hpp`, `trie.cpp`)

Each node has 41 child pointers (a–z, 0–9, `.`, `-`, `_`, `:`, space) and is case-insensitive. Every node stores `passCount`, the number of words in its subtree, and every terminal node stores payload ids.

| Operation | Complexity |
|---|---|
| insert / erase (prunes empty branches) | O(L) |
| countWithPrefix | O(L) |
| autocomplete | O(L + nodes explored), stops at the limit; lexicographic order |

**Use.** The global search bar indexes 222 terms (device IDs, hostnames, IPs, names, CVE IDs and names) in about 2,300 nodes. The dropdown reports nodes visited and how many terms share the prefix. A missing prefix stops as soon as a child pointer is null. Space trade-off: 41 pointers × 8 bytes per node (≈ 380 B), shown in the Lab.

## 9. Linear structures (`linear.hpp`)

- **CircularQueue**: BFS frontier; O(1) amortised enqueue and dequeue.
- **LinkedStack**: iterative DFS and the **What-If undo history**. Each intervention pushes a record of exactly what it changed (connections disabled, vulnerability records patched, previous status, an added firewall vertex); undo pops and inverts it, LIFO. A test checks that undoing three interventions restores identical metrics.
- **DoublyLinkedList**: the **investigation timeline**. Replay steps forwards and backwards in O(1). The list is bounded to 500 events by `popFront`.

## 10. Adjacency matrix (`AdjacencyMatrix`)

It is built from the live graph by compacting live ids to 0..n−1. It is used only where it is the better tool, or where it makes a useful comparison:

- BFS on the matrix scans whole rows: O(V²) work, measured against the list's O(V + E).
- **Floyd–Warshall**, O(V³): all-pairs cheapest cost, shown as an entry-point × crown-jewel likelihood heat-map.

## 11. Choke-point analysis (`chokePoints`)

For every candidate vertex or edge, Sentinel removes it *virtually* (BFS with one vertex or edge ignored), re-runs BFS and measures how many crown jewels and devices drop out of reach. That is O(V·(V + E)) for vertices and O(E·(V + E)) for edges, a few thousand operations here. For patches, it marks the vulnerability patched, recomputes edge weights and re-runs Dijkstra. Patches are ranked by the drop in **expected crown-jewel exposure** (the sum over crown jewels of the most-probable-path likelihood). All candidates are ranked with the min-heap. Finding a *minimum* critical set is NP-hard; this greedy measurement is a polynomial, explainable approximation (see RESEARCH.md §5).

## Complexity claims checked against the code

- Hash O(1) average holds only because the load factor is bounded (resize at 0.75), and the worst case is stated as O(n).
- Dijkstra's O((V + E) log V) relies on `updateKey` being O(log n), which needs the `pos_` index. A plain `std::priority_queue` would need lazy deletion instead.
- Path enumeration is **not** claimed to be polynomial. It is capped, and the cap is reported.
- `removeVertex` is O(V + E), not O(degree), because the lists are singly linked and outgoing only.
