<div align="center">

# 🛡️ Sentinel

### Intelligent Cyberattack Investigation Engine

**A C++ data-structures-and-algorithms engine for network topology analysis, attack-path discovery, vulnerability prioritisation and what-if security simulation.**

![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?logo=nodedotjs&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)
![Tests](https://img.shields.io/badge/unit%20checks-1%2C432%20passing-2ea44f)
![License](https://img.shields.io/badge/license-MIT-blue)

</div>

---

## 📖 Introduction

Sentinel models an organisation's network as a **weighted directed graph**. You mark a device as compromised (a *simulation*), and Sentinel works out:

- **where an attacker could move next** (the blast radius),
- **the most probable route** to each critical asset ("crown jewel"),
- **which systems to investigate first**, and why,
- **how a patch, a firewall rule or isolating a device changes that exposure**, measured rather than guessed.

It does not just list alerts. It explains the relationships behind them: every path, score and recommendation can be traced to a formula and to a measured change in the graph.

Every data structure (graph, queues, stacks, heap, hash tables, AVL tree, trie, linked lists, matrix) is **implemented from scratch in C++17**. The web interface only renders what the engine computes.

> [!NOTE]
> All data is a deterministic **synthetic** network ("Northwind Logistics": 45 devices, 152 connections, 8 segments). CVE identifiers and CVSS v3.x scores are real (from NVD), but their placement on devices is simulated. Reachable systems are *potential* attacker movement, never observed intrusions.

---

## ✨ Key features

| Feature | What it does | Powered by |
|---|---|---|
| 🎯 **Attack-path discovery** | The most probable route from a compromised device to every crown jewel | Dijkstra on `−ln p` edge costs + indexed min-heap |
| 💥 **Blast radius** | Everything reachable, layered by hop distance | Multi-source BFS (circular queue) |
| 🔀 **Path comparison** | Fewest hops vs most probable vs highest vulnerability exposure, side by side | BFS · Dijkstra · DFS path census |
| 🔁 **Reverse reachability** | "Who could reach this database?" | BFS on the transposed graph |
| 🔄 **Trust-cycle detection** | Finds loops such as domain-controller replication | DFS colouring (back edges) |
| 📊 **Explainable risk scoring** | Six-factor device score with every weight and contribution shown | AVL-tree risk index, range queries |
| 🧯 **Vulnerability prioritisation** | CVSS + criticality + reachability + KEV + exposure | Floyd heapify + extract-min |
| 🧪 **What-if simulator** | Patch, isolate, block protocols, add firewalls, harden; see the exposure change; undo exactly | Stack-based undo history |
| 🚧 **Choke-point analysis** | Which single device, edge or patch removes the most exposure | Virtual removal + BFS/Dijkstra, ranked by heap |
| 🔎 **Global search** | Autocomplete over IDs, hostnames, IPs and CVEs | 41-way trie |
| 🎞️ **Investigation replay** | Step through the timeline forwards and backwards | Doubly linked list |
| 🧠 **Ask Sentinel** | Plain-English questions answered from graph analyses (rule-based, no LLM, no paid API) | Hash indexes + the same algorithms |
| 🔬 **DSA laboratory** | Interactive hash collisions, AVL rotations, heap operations, trie, list-vs-matrix and benchmarks | Each structure, live |

---

## 🖼️ Screenshots

Captured from the running application (Scenario A loaded).

| Command centre | Investigation workspace |
|---|---|
| ![Command centre](docs/screenshots/command-centre.png) | ![Investigation](docs/screenshots/investigation.png) |
| **Network topology** | **What-if simulator** |
| ![Network topology](docs/screenshots/topology.png) | ![What-if simulator](docs/screenshots/simulator.png) |
| **DSA laboratory** | **Vulnerability intelligence** |
| ![DSA laboratory](docs/screenshots/lab.png) | ![Vulnerabilities](docs/screenshots/vulnerabilities.png) |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph Browser["🖥️ Web UI (web/)"]
        UI["React 19 + TypeScript<br/>Vite · Tailwind CSS v4<br/>custom SVG network canvas"]
    end
    subgraph Bridge["🔌 Node bridge (server/)"]
        HTTP["HTTP server :8787<br/>command allow-list<br/>static files · crash restart<br/>zero npm dependencies"]
    end
    subgraph Engine["⚙️ C++17 engine (engine/)"]
        CORE["Engine state + dispatcher<br/>~40 commands"]
        DSA["Custom DSA library<br/>graph · heap · hash · AVL · trie · lists"]
        DATA["Seeded dataset<br/>scenarios A / B / C"]
        CORE --> DSA
        CORE --> DATA
    end
    UI -- "POST /api/&lt;command&gt;<br/>JSON" --> HTTP
    HTTP -- "one JSON line<br/>stdin" --> CORE
    CORE -- "one JSON line<br/>stdout" --> HTTP
    HTTP -- "JSON + timing" --> UI
```

- **C++ owns all state.** The UI never computes a finding; it renders engine answers.
- **One process, JSON lines.** Simpler and easier to explain than a C++ HTTP server or microservices.
- **Deterministic.** SplitMix64 with a fixed seed, heap ties broken by ID, edge lists kept in insertion order. Two runs give byte-identical output, and a unit test checks this.

### The investigation pipeline

```mermaid
flowchart LR
    A["1 · Hash lookup<br/>resolve ID / IP / hostname"] --> B["2 · BFS<br/>blast radius & hop layers"]
    B --> C["3 · DFS<br/>trust cycles & path census"]
    C --> D["4 · Dijkstra<br/>most probable paths"]
    D --> E["5 · Min-heap<br/>investigation queue"]
    E --> F["6 · Floyd heapify<br/>vulnerability queue"]
    F --> G["7 · AVL re-key<br/>risk index"]
    G --> H["8 · Narrative<br/>& recommendations"]
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · API reference: [docs/API.md](docs/API.md)

---

## 🧰 Technology stack

| Layer | Technology |
|---|---|
| Analysis engine | **C++17**, no external libraries (STL used only for auxiliary storage) |
| Build | `engine/build.py` (auto-detects g++, clang++ or Zig's clang), `CMakeLists.txt` |
| Bridge | **Node.js 20+**, built-in `http` and `child_process` only |
| Frontend | **React 19**, **TypeScript**, **Vite**, **Tailwind CSS v4**, Framer Motion, Lucide icons |
| Fonts | Archivo (variable), JetBrains Mono (self-hosted via Fontsource) |
| Tests | Custom C++ test harness (36 suites, 1,432 checks) + Node HTTP integration test |

---

## 🧮 DSA concepts and their applications

| Structure (custom C++) | Used for in Sentinel |
|---|---|
| **Graph** (adjacency list, linked edge lists) | The network itself; every attack-path algorithm; transpose for reverse reachability |
| **BFS** (circular queue) | Blast radius, hop layers, fewest-hop paths, "who can reach this asset?" |
| **DFS** (linked stack, iterative) | Exploration order, trust-cycle detection (back edges), simple-path census |
| **Dijkstra** (indexed min-heap) | Most probable attack path, since edge cost = `−ln p` |
| **Indexed binary min-heap** (decrease-key, remove, Floyd build) | Dijkstra frontier, investigation queue, vulnerability queue, choke-point ranking |
| **Hash table, separate chaining** (resize at 0.75) | Device-ID and hostname index |
| **Hash table, open addressing** (linear probing, tombstones) | IP-address index |
| **AVL tree** (LL, RR, LR, RL rotations) | Device risk index, CVSS severity index, range queries, top-k |
| **Trie** (41-way, prefix counts) | Search-bar autocomplete over 222 terms |
| **Stack** | What-if undo history (LIFO) |
| **Doubly linked list** | Investigation timeline replay |
| **Adjacency matrix** | List-vs-matrix comparison, Floyd–Warshall entry-point × crown-jewel heat map |

### Why `−ln p`?

Each connection has a success likelihood `p`. Setting the edge cost to `−ln p` means:

```
cost(path) = −ln p₁ − ln p₂ − … − ln pₖ = −ln(p₁ · p₂ · … · pₖ)
```

so **the cheapest path is the most probable attack path**, and `e^(−cost)` is its likelihood. Because `0 < p ≤ 1`, every cost is ≥ 0, which is exactly what Dijkstra requires.

### Transparent scoring

- **Hop likelihood:** `p = baseP(protocol)`, raised by the worst open vulnerability on the target: `p' = 1 − (1 − p)(1 − 0.9·CVSS/10)`. It is halved for hardened targets (MFA/EDR) and multiplied by 0.6 behind an inspection firewall.
- **Device risk (0–100):** `100 × (0.30·severity + 0.20·criticality + 0.20·reach + 0.10·KEV + 0.10·exposure + 0.10·downstream)`. **Act** ≥ 65, **Attend** ≥ 40, otherwise **Track**.
- **Vulnerability priority:** `100 × (0.40·CVSS/10 + 0.20·criticality + 0.20·reach + 0.10·KEV + 0.10·exposure)`.

Full explanations, invariants and proofs: [docs/DSA.md](docs/DSA.md). Domain research and sources: [docs/RESEARCH.md](docs/RESEARCH.md).

---

## 🚀 Installation

### Prerequisites

| Tool | Version | Notes |
|---|---|---|
| **Node.js** | 20 or newer | runs the bridge and builds the UI |
| **Python** | 3.9 or newer | runs the engine build script |
| **C++17 compiler** | g++ 9+, clang++ 10+ or MSVC via CMake | see below if you have none |

No C++ compiler? Install Zig's portable clang toolchain into a virtual environment; `engine/build.py` detects it automatically:

```bash
python -m venv .venv
# Windows:      .venv\Scripts\pip install ziglang
# macOS/Linux:  .venv/bin/pip install ziglang
```

> The first build with Zig can take several minutes while it builds its runtime cache; later builds take seconds.

### Get the code and build

```bash
git clone https://github.com/shivamrana112/Sentinel.git
cd Sentinel

# 1. Build the C++ engine and run its unit tests
python engine/build.py --test

# 2. Install and build the web UI
npm --prefix web install
npm --prefix web run build
```

Or, with CMake: `cmake -S engine -B engine/build && cmake --build engine/build`.

---

## ▶️ Running locally

```bash
node server/index.mjs
```

Open **http://localhost:8787**. That is the whole app: the bridge serves the built UI and starts the engine.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8787` | HTTP port |
| `HOST` | `127.0.0.1` | bind address (local only by default) |
| `SENTINEL_ENGINE` | `engine/build/sentinel_engine[.exe]` | path to the engine binary |

See [`.env.example`](.env.example). Sentinel needs **no API keys or secrets**.

**UI development with hot reload:** keep `node server/index.mjs` running and start `npm --prefix web run dev` (Vite on :5173 proxies `/api` to :8787).

**Terminal demo without the UI:** `engine/build/sentinel_engine --demo`.

---

## 🧪 Testing

```bash
python engine/build.py --test     # 36 unit-test suites, 1,432 checks
node server/smoke-test.mjs        # HTTP integration test of all three scenarios
npm test                          # both of the above
```

The unit tests cover: empty and disconnected graphs, duplicate devices, forced hash collisions, tombstones, a full open-addressing table, resizing, all four AVL rotations and two-child deletion, AVL height bounds after 2,000 random operations, empty heaps, decrease-key, missing trie prefixes, unreachable destinations, equal path costs, dynamic graph updates, deterministic output, and undo restoring state exactly.

> On Windows, stop the running server before rebuilding: the linker cannot overwrite an engine binary that is in use.

---

## 🕵️ Example investigation workflow

```mermaid
sequenceDiagram
    actor Analyst
    participant UI as Web UI
    participant E as C++ engine
    Analyst->>UI: Load Scenario A (WS-FIN-01 phished)
    UI->>E: loadScenario {id: "A"}
    Analyst->>UI: Run investigation
    UI->>E: investigate
    E-->>UI: 27 reachable · 7 crown jewels · 838 paths
    Analyst->>UI: Compare paths to DC-01
    UI->>E: comparePaths
    E-->>UI: BFS vs Dijkstra vs DFS routes
    Analyst->>UI: Patch, block SMB, isolate JUMP-01
    UI->>E: intervene ×3
    E-->>UI: exposure before → after
    Analyst->>UI: Undo ×3
    E-->>UI: baseline restored exactly
```

| Scenario | Starting point | What Sentinel shows |
|---|---|---|
| **A** Compromised finance workstation | `WS-FIN-01` | 27 reachable devices, 7 crown jewels exposed, 838 simple paths. The ledger database is one SQL hop away (81%); DC-01 is reached through the EternalBlue file server and PrintNightmare (80%). |
| **B** Exposed customer database | `DB-CUST-01` | 38 devices can reach it. Log4Shell on the customer portal and MOVEit are one-hop entry points (80.5%). |
| **C** Security intervention | `INTERNET` | Baseline: 948 paths, exposure index 53.0. Patching ProxyLogon and Log4Shell, blocking SMB from CORP to SRV and isolating JUMP-01 gives 439 paths and exposure 43.1. Undo restores the baseline exactly. |

A step-by-step demo script is in [docs/DEMO.md](docs/DEMO.md).

---

## ⏱️ Algorithm complexity

| Operation | Time | Space |
|---|---|---|
| BFS / DFS (adjacency list) | O(V + E) | O(V) |
| BFS (adjacency matrix) | O(V²) | O(V²) |
| Dijkstra (indexed binary heap) | O((V + E) log V) | O(V) |
| Floyd–Warshall | O(V³) | O(V²) |
| Simple-path enumeration (DFS) | O(b^k), capped by depth and count | O(k) |
| Heap push / pop / decrease-key / remove | O(log n) | O(n) |
| Heap build (Floyd) | O(n) | — |
| Hash insert / find / erase | O(1) average, O(n) worst | O(n) |
| AVL insert / erase / find | O(log n) | O(n) |
| AVL range query / top-k | O(log n + k) | — |
| Trie insert / prefix count | O(L) | O(41 · nodes) |
| Choke-point analysis (vertices) | O(V · (V + E)) | O(V) |
| Undo (stack pop) / timeline step | O(1) | — |

Measured in the DSA laboratory: from WS-FIN-01, list BFS examines **95 edges** while matrix BFS scans **1,260 cells**; 2,000 trie prefix searches take about **17 ms** against about **314 ms** for a linear scan (timings vary by machine).

---

## 📁 Project structure

```
Sentinel/
├── engine/                     C++17 analysis engine
│   ├── include/sentinel/       custom data structures (header templates)
│   │   ├── graph.hpp           adjacency list, BFS, DFS, Dijkstra, matrix
│   │   ├── min_heap.hpp        indexed binary min-heap
│   │   ├── hash_table.hpp      chaining + open addressing
│   │   ├── avl_tree.hpp        AVL with LL/RR/LR/RL rotations
│   │   ├── trie.hpp            41-way trie
│   │   ├── linear.hpp          circular queue, linked stack, doubly linked list
│   │   ├── model.hpp           devices, vulnerabilities, scoring formulas
│   │   ├── engine.hpp          engine state and command interface
│   │   └── json.hpp            minimal JSON value
│   ├── src/
│   │   ├── dataset.cpp         seeded network, CVE catalogue, scenarios A/B/C
│   │   ├── analysis.cpp        investigation, paths, simulator, reports
│   │   ├── lab.cpp             DSA laboratory and benchmarks
│   │   ├── engine.cpp          indexes, edge weights, dispatcher
│   │   └── main.cpp            stdin/stdout protocol, --demo
│   ├── tests/test_main.cpp     36 unit-test suites
│   ├── build.py                portable build script
│   └── CMakeLists.txt
├── server/
│   ├── index.mjs               HTTP ↔ engine bridge (no dependencies)
│   └── smoke-test.mjs          integration test
├── web/                        React + TypeScript UI
│   └── src/
│       ├── pages/              CommandCentre, Topology, Investigation,
│       │                       Vulnerabilities, Simulator, Lab, Reports
│       └── components/         NetworkCanvas, DeviceDrawer, HeapTree, …
├── docs/                       ARCHITECTURE, DSA, API, DEMO, RESEARCH, screenshots
├── .env.example
├── LICENSE
└── README.md
```

---

## 🔭 Future improvements

- **Richer attack semantics:** model privileges and credentials as separate graph layers (as MulVAL and BloodHound do), not one protocol per directed pair.
- **Live threat data:** EPSS and CISA KEV feeds instead of the illustrative values.
- **More algorithms:** Yen's k-shortest paths, dominator trees for guaranteed choke points, min-cut segmentation suggestions.
- **Real topology import:** Nmap XML, BloodHound JSON or cloud inventory exports.
- **Persistence:** a B+ tree on-disk vulnerability index and saved investigations.
- **Optional narration:** an LLM could rephrase the deterministic findings, without being allowed to invent any.

---

## 👥 Contributors

Built as a **DSA Engineering Laboratory** project.

| Contributor | Role |
|---|---|
| [@shivamrana112](https://github.com/shivamrana112) | Design, C++ engine, web UI, documentation |

Contributions are welcome: open an issue or a pull request. Please run `npm test` before submitting.

---

## 📄 License

Released under the [MIT License](LICENSE).

<div align="center"><sub>Sentinel is an educational simulation. It does not scan real networks and makes no claims about real systems.</sub></div>
