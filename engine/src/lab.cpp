// lab.cpp — the DSA Laboratory: isolated sandboxes for each structure,
// adjacency-list vs adjacency-matrix comparison, and benchmarks of the custom
// implementations against their C++ standard-library counterparts.
#include "sentinel/engine.hpp"

#include <algorithm>
#include <chrono>
#include <climits>
#include <cstdio>
#include <functional>
#include <map>
#include <queue>
#include <unordered_map>

namespace sentinel {

namespace {
using Clock = std::chrono::steady_clock;
double usSince(Clock::time_point t0) {
    return std::chrono::duration<double, std::micro>(Clock::now() - t0).count();
}
Json moveList(const std::vector<HeapMove>& moves) {
    Json mv = Json::array();
    for (auto& m : moves) {
        Json p = Json::array();
        p.push(m.i);
        p.push(m.j);
        mv.push(std::move(p));
    }
    return mv;
}
// Keeps the optimiser from deleting benchmark loops.
volatile long long g_sink = 0;
} // namespace

// ================================================================ hashing
Json Engine::labHash(const Json& a) {
    std::string op = a.str("op", "state");
    if (op == "reset" || !labChain_) {
        int cap = std::max(2, std::min(64, a.integer("capacity", 8)));
        bool autoResize = a.boolean("autoResize", false);
        labChain_.reset(new ChainedHashTable(static_cast<std::size_t>(cap), 0.75));
        labOpen_.reset(new OpenAddressingHashTable(static_cast<std::size_t>(cap), 0.75));
        labChain_->autoResize = autoResize;
        labOpen_->autoResize = autoResize;
        if (a.boolean("seed", true)) {
            // Chosen so that, at capacity 8, DC-02/JUMP-01 and WS-FIN-01/DB-CUST-01 collide.
            const char* seedKeys[] = {"DC-01", "DC-02", "JUMP-01", "WS-FIN-01", "DB-CUST-01"};
            // Without resizing, leave at least one free slot in the open-addressing table.
            int limit = std::min(5, cap - 1);
            int v = 0;
            for (const char* k : seedKeys) {
                if (v >= limit) break;
                labChain_->insert(k, v);
                labOpen_->insert(k, v);
                ++v;
            }
        }
    }
    Json r;
    std::string key = a.str("key");
    if (op == "insert" || op == "find" || op == "erase") {
        if (key.empty()) throw EngineError("enter a key such as a device id or IP address");
        if (key.size() > 40) throw EngineError("keys are limited to 40 characters in the lab");
        Json last;
        last["op"] = op;
        last["key"] = key;
        last["hash"] = std::to_string(polyHash(key));
        last["chainBucket"] = static_cast<long long>(labChain_->bucketOf(key));
        last["openHome"] = static_cast<long long>(labOpen_->bucketOf(key));
        long long cColl = labChain_->stats.collisions, oColl = labOpen_->stats.collisions;
        if (op == "insert") {
            int value = static_cast<int>(labChain_->size());
            last["chainInserted"] = labChain_->insert(key, value);
            try {
                last["openInserted"] = labOpen_->insert(key, value);
            } catch (const std::runtime_error&) {
                throw EngineError("The open-addressing table is full. Every slot is occupied, so linear probing "
                                  "cannot place another key. Turn on automatic resizing or erase a key.");
            }
            last["chainCollision"] = labChain_->stats.collisions > cColl;
            last["openCollision"] = labOpen_->stats.collisions > oColl;
        } else if (op == "erase") {
            last["chainErased"] = labChain_->erase(key);
            last["openErased"] = labOpen_->erase(key);
        }
        ProbeTrace ct = labChain_->trace(key), ot = labOpen_->trace(key);
        Json cp = Json::array(), opr = Json::array();
        for (auto x : ct.visited) cp.push(static_cast<long long>(x));
        for (auto x : ot.visited) opr.push(static_cast<long long>(x));
        last["chainProbe"] = std::move(cp);
        last["openProbe"] = std::move(opr);
        last["found"] = ct.found;
        // trace() after the op reflects the table's new shape; recompute buckets after possible resize
        last["chainBucket"] = static_cast<long long>(labChain_->bucketOf(key));
        last["openHome"] = static_cast<long long>(labOpen_->bucketOf(key));
        r["last"] = std::move(last);
    }
    Json chain;
    Json buckets = Json::array();
    for (auto& b : labChain_->buckets()) {
        Json bj = Json::array();
        for (auto& k : b) bj.push(k);
        buckets.push(std::move(bj));
    }
    chain["buckets"] = std::move(buckets);
    chain["size"] = static_cast<long long>(labChain_->size());
    chain["capacity"] = static_cast<long long>(labChain_->capacity());
    chain["loadFactor"] = labChain_->loadFactor();
    chain["longestChain"] = static_cast<long long>(labChain_->longestChain());
    chain["collisions"] = labChain_->stats.collisions;
    chain["probes"] = labChain_->stats.probes;
    chain["resizes"] = labChain_->stats.resizes;
    r["chain"] = std::move(chain);
    Json open;
    Json slots = Json::array();
    for (auto& s : labOpen_->slots()) {
        Json sj;
        sj["key"] = s.key;
        sj["state"] = s.state;
        sj["home"] = static_cast<long long>(s.home);
        slots.push(std::move(sj));
    }
    open["slots"] = std::move(slots);
    open["size"] = static_cast<long long>(labOpen_->size());
    open["capacity"] = static_cast<long long>(labOpen_->capacity());
    open["loadFactor"] = labOpen_->loadFactor();
    open["tombstones"] = static_cast<long long>(labOpen_->tombstones());
    open["collisions"] = labOpen_->stats.collisions;
    open["probes"] = labOpen_->stats.probes;
    open["resizes"] = labOpen_->stats.resizes;
    r["open"] = std::move(open);
    r["autoResize"] = labChain_->autoResize;
    r["hashFunction"] = "h(s) = sum s[i] * 31^(n-1-i) mod 2^64, bucket = h mod capacity";
    // Live index statistics for comparison
    Json live;
    live["idIndexCapacity"] = static_cast<long long>(idIndex_->capacity());
    live["idIndexLoad"] = idIndex_->loadFactor();
    live["idIndexLongestChain"] = static_cast<long long>(idIndex_->longestChain());
    live["ipIndexCapacity"] = static_cast<long long>(ipIndex_->capacity());
    live["ipIndexLoad"] = ipIndex_->loadFactor();
    live["idIndexResizes"] = idIndex_->stats.resizes;
    live["ipIndexResizes"] = ipIndex_->stats.resizes;
    r["liveIndexes"] = std::move(live);
    return r;
}

// ===================================================================== AVL
Json Engine::labAvl(const Json& a) {
    std::string op = a.str("op", "state");
    if (op == "reset" || !labAvl_) {
        labAvl_.reset(new AvlTree<int, int>());
        labAvl_->keyToString = [](const int& k) { return std::to_string(k); };
        if (a.boolean("seed", true))
            for (int k : {50, 30, 70, 20, 40, 60, 80}) labAvl_->insert(k, k);
        labAvl_->rotations = 0;
    }
    std::vector<AvlRotation> rotations;
    labAvl_->rotationLog = &rotations;
    Json r;
    Json last;
    last["op"] = op;
    if (op == "insert" || op == "erase" || op == "find") {
        if (!a.has("key")) throw EngineError("enter an integer key");
        int key = a.integer("key");
        if (key < -999 || key > 9999) throw EngineError("lab keys must be between -999 and 9999");
        last["key"] = key;
        if (op == "insert") {
            if (labAvl_->size() >= 63) throw EngineError("the lab tree is limited to 63 keys so it stays readable");
            last["inserted"] = labAvl_->insert(key, key);
        } else if (op == "erase") {
            last["erased"] = labAvl_->erase(key);
        }
        int depth = labAvl_->searchDepth(key);
        last["found"] = depth > 0;
        last["visited"] = depth > 0 ? depth : -depth;
        // path of keys visited
        Json path = Json::array();
        const auto* n = labAvl_->root();
        while (n) {
            path.push(n->key);
            if (key < n->key) n = n->left;
            else if (key > n->key) n = n->right;
            else break;
        }
        last["path"] = std::move(path);
    } else if (op == "sequence") {
        // Insert an ascending run to force repeated RR rotations (a plain BST would become a list).
        int start = a.integer("start", 1);
        for (int k = start; k < start + 7 && labAvl_->size() < 63; ++k) labAvl_->insert(k, k);
    }
    labAvl_->rotationLog = nullptr;
    Json rots = Json::array();
    for (auto& x : rotations) {
        Json j;
        j["kind"] = x.kind;
        j["pivot"] = x.pivot;
        j["during"] = x.during;
        rots.push(std::move(j));
    }
    last["rotations"] = std::move(rots);
    r["last"] = std::move(last);
    std::function<Json(const AvlTree<int, int>::Node*)> build = [&](const AvlTree<int, int>::Node* n) -> Json {
        if (!n) return Json();
        Json j;
        j["key"] = n->key;
        j["height"] = n->height;
        int hl = n->left ? n->left->height : 0, hr = n->right ? n->right->height : 0;
        j["balance"] = hl - hr;
        j["left"] = build(n->left);
        j["right"] = build(n->right);
        return j;
    };
    r["tree"] = build(labAvl_->root());
    Json inorder = Json::array();
    labAvl_->inorder([&](const int& k, const int&) { inorder.push(k); });
    r["inorder"] = std::move(inorder);
    r["height"] = labAvl_->height();
    r["size"] = static_cast<long long>(labAvl_->size());
    r["valid"] = labAvl_->validate();
    r["totalRotations"] = labAvl_->rotations;
    return r;
}

// ==================================================================== heap
Json Engine::labHeap(const Json& a) {
    std::string op = a.str("op", "state");
    if (op == "reset" || !labHeap_) {
        labHeap_.reset(new IndexedMinHeap(64));
        labHeapKeys_.assign(64, 0);
        labHeapNext_ = 0;
        if (a.boolean("seed", true)) {
            for (double k : {42.0, 17.0, 63.0, 8.0, 25.0, 51.0}) {
                labHeap_->push(labHeapNext_, k);
                ++labHeapNext_;
            }
        }
        labHeap_->stats.reset();
    }
    std::vector<HeapMove> moves;
    labHeap_->moveLog = &moves;
    Json last;
    last["op"] = op;
    long long c0 = labHeap_->stats.comparisons;
    if (op == "push") {
        if (labHeap_->size() >= 31) throw EngineError("the lab heap is limited to 31 items so the tree stays readable");
        double key = a.num("key", 50);
        if (labHeapNext_ >= 63) throw EngineError("reset the heap to reuse item labels");
        labHeap_->push(labHeapNext_, key);
        last["handle"] = labHeapNext_;
        last["key"] = key;
        ++labHeapNext_;
    } else if (op == "pop") {
        if (labHeap_->empty()) throw EngineError("the heap is empty: nothing to extract");
        double key = labHeap_->keyOf(labHeap_->top());
        last["handle"] = labHeap_->pop();
        last["key"] = key;
    } else if (op == "update") {
        int h = a.integer("handle", -1);
        if (!labHeap_->contains(h)) throw EngineError("item #" + std::to_string(h) + " is not in the heap");
        double old = labHeap_->keyOf(h);
        double key = a.num("key", old);
        labHeap_->updateKey(h, key);
        last["handle"] = h;
        last["key"] = key;
        last["oldKey"] = old;
    } else if (op == "remove") {
        int h = a.integer("handle", -1);
        if (!labHeap_->contains(h)) throw EngineError("item #" + std::to_string(h) + " is not in the heap");
        last["key"] = labHeap_->keyOf(h);
        labHeap_->remove(h);
        last["handle"] = h;
    } else if (op == "build") {
        const Json& ks = a.get("keys");
        if (!ks.isArray() || ks.size() == 0) throw EngineError("provide a list of keys to heapify");
        if (ks.size() > 31) throw EngineError("heapify accepts at most 31 keys in the lab");
        std::vector<int> hs;
        std::vector<double> kv;
        labHeapNext_ = 0;
        for (const auto& k : ks.items()) {
            if (!k.isNumber()) throw EngineError("heap keys must be numbers");
            hs.push_back(labHeapNext_++);
            kv.push_back(k.asNumber());
        }
        // Record the unordered array first, then heapify — UI animates the sift-downs.
        labHeap_->stats.reset();
        labHeap_->build(hs, kv);
        Json input = Json::array();
        for (double k : kv) input.push(k);
        last["input"] = std::move(input);
    }
    labHeap_->moveLog = nullptr;
    last["moves"] = moveList(moves);
    last["comparisons"] = labHeap_->stats.comparisons - c0;
    Json r;
    r["last"] = std::move(last);
    Json arr = Json::array();
    for (int i = 0; i < labHeap_->size(); ++i) {
        Json e;
        e["handle"] = labHeap_->at(i);
        e["key"] = labHeap_->keyOf(labHeap_->at(i));
        arr.push(std::move(e));
    }
    r["array"] = std::move(arr);
    r["size"] = labHeap_->size();
    r["comparisons"] = labHeap_->stats.comparisons;
    r["swaps"] = labHeap_->stats.swaps;
    return r;
}

// ==================================================================== trie
Json Engine::labTrie(const Json& a) {
    std::string op = a.str("op", "state");
    if (op == "reset" || !labTrie_) {
        labTrie_.reset(new Trie());
        if (a.boolean("seed", true)) {
            const char* seed[] = {"dc01", "dc02", "db-cust", "db-fin", "dev", "web", "ws-fin"};
            int i = 0;
            for (const char* w : seed) labTrie_->insert(w, i++);
        }
    }
    Json r;
    Json last;
    last["op"] = op;
    std::string word = a.str("word");
    if (op == "insert" || op == "erase") {
        std::string w = Trie::normalise(word);
        if (w.empty()) throw EngineError("enter a word using letters, digits, '.', '-', '_' or ':'");
        if (w.size() > 24) throw EngineError("lab words are limited to 24 characters");
        if (op == "insert") {
            if (labTrie_->words() >= 40) throw EngineError("the lab trie is limited to 40 words");
            last["changed"] = labTrie_->insert(w, static_cast<int>(labTrie_->words()) + 1000);
        } else {
            // Erase every payload attached to the word.
            bool any = false;
            auto ms = labTrie_->autocomplete(w, 100);
            for (auto& m : ms)
                if (m.word == w) any = labTrie_->erase(w, m.payload) || any;
            last["changed"] = any;
        }
        last["word"] = w;
    }
    std::string prefix = Trie::normalise(a.str("prefix", op == "search" ? word : ""));
    int visited = 0;
    auto matches = labTrie_->autocomplete(prefix, 20, &visited);
    Json sug = Json::array();
    for (auto& m : matches) sug.push(m.word);
    last["prefix"] = prefix;
    last["suggestions"] = std::move(sug);
    last["nodesVisited"] = visited;
    last["matchedLength"] = labTrie_->matchedPrefixLength(prefix);
    last["countWithPrefix"] = labTrie_->countWithPrefix(prefix);
    r["last"] = std::move(last);
    std::function<Json(const Trie::Node*, char)> build = [&](const Trie::Node* n, char ch) -> Json {
        Json j;
        j["ch"] = std::string(1, ch);
        j["end"] = !n->payloads.empty();
        j["count"] = n->passCount;
        Json kids = Json::array();
        for (int i = 0; i < Trie::kAlphabet; ++i)
            if (n->child[i]) kids.push(build(n->child[i], Trie::charAt(i)));
        j["children"] = std::move(kids);
        return j;
    };
    r["tree"] = build(labTrie_->root(), '*');
    r["nodes"] = static_cast<long long>(labTrie_->nodes());
    r["words"] = static_cast<long long>(labTrie_->words());
    r["bytesPerNode"] = static_cast<long long>(sizeof(Trie::Node));
    // Live trie statistics
    r["liveNodes"] = static_cast<long long>(trie_->nodes());
    r["liveWords"] = static_cast<long long>(trie_->words());
    return r;
}

// ======================================================= list vs matrix
Json Engine::labMatrix() const {
    AdjacencyMatrix mat(graph_);
    Json r;
    int V = graph_.vertexCount(), E = graph_.edgeCount();
    r["vertices"] = V;
    r["edges"] = E;
    r["density"] = V > 1 ? static_cast<double>(E) / (static_cast<double>(V) * (V - 1)) : 0.0;
    long long listBytes = static_cast<long long>(graph_.idBound()) * 16 + static_cast<long long>(E) * static_cast<long long>(sizeof(Edge));
    long long matBytes = static_cast<long long>(V) * V * static_cast<long long>(sizeof(double));
    r["listBytes"] = listBytes;
    r["matrixBytes"] = matBytes;
    int src = resolve("INTERNET");
    std::vector<int> cs = compromisedSet();
    if (!cs.empty()) src = cs.front();
    if (src < 0) {
        for (int v = 0; v < graph_.idBound(); ++v) if (graph_.alive(v)) { src = v; break; }
    }
    r["source"] = src >= 0 ? Json(devices_[src].id) : Json();
    if (src >= 0) {
        const int reps = 300;
        auto t0 = Clock::now();
        int listExamined = 0;
        for (int i = 0; i < reps; ++i) listExamined = bfs(graph_, {src}).edgesExamined;
        double listUs = usSince(t0) / reps;
        long long cells = 0;
        auto t1 = Clock::now();
        for (int i = 0; i < reps; ++i) g_sink += static_cast<long long>(mat.bfsOrder(mat.indexOf(src), cells).size());
        double matUs = usSince(t1) / reps;
        r["listWork"] = listExamined;
        r["matrixWork"] = cells;
        r["listMicros"] = listUs;
        r["matrixMicros"] = matUs;
    }
    // Floyd-Warshall: all-pairs cheapest path, shown as likelihood from entry points to crown jewels.
    auto t2 = Clock::now();
    std::vector<double> d = mat.floydWarshall();
    r["floydMicros"] = usSince(t2);
    std::vector<int> rows, cols;
    for (const Device& dv : devices_) {
        if (!dv.alive) continue;
        if ((dv.exposure >= 0.9 && dv.type != "internet") || dv.status == "compromised") rows.push_back(dv.vid);
        if (dv.criticality >= 5) cols.push_back(dv.vid);
    }
    Json rj = Json::array(), cj = Json::array(), cells = Json::array();
    for (int c : cols) cj.push(devices_[c].id);
    for (int rv : rows) {
        rj.push(devices_[rv].id);
        Json row = Json::array();
        for (int c : cols) {
            double cost = d[mat.indexOf(rv) * mat.n() + mat.indexOf(c)];
            row.push(cost < kInf ? std::exp(-cost) : 0.0);
        }
        cells.push(std::move(row));
    }
    Json fw;
    fw["rows"] = std::move(rj);
    fw["cols"] = std::move(cj);
    fw["probability"] = std::move(cells);
    r["floyd"] = std::move(fw);
    // Small excerpt of the matrix itself (first 14 x 14) for display.
    int k = std::min(14, mat.n());
    Json ids = Json::array(), grid = Json::array();
    for (int i = 0; i < k; ++i) {
        ids.push(devices_[mat.vertexId(i)].id);
        Json row = Json::array();
        for (int j = 0; j < k; ++j) row.push(mat.hasEdge(i, j) ? 1 : 0);
        grid.push(std::move(row));
    }
    r["excerptIds"] = std::move(ids);
    r["excerpt"] = std::move(grid);
    return r;
}

// ============================================================== benchmark
Json Engine::benchmark(const Json& a) const {
    int n = std::max(1000, std::min(200000, a.integer("n", 20000)));
    SplitMix64 rng(42);
    std::vector<std::string> keys;
    keys.reserve(n);
    for (int i = 0; i < n; ++i) {
        char buf[48];
        std::snprintf(buf, sizeof buf, "host-%08llx.corp", static_cast<unsigned long long>(rng.next() & 0xffffffffull));
        keys.emplace_back(buf);
    }
    std::vector<double> nums(n);
    for (auto& x : nums) x = rng.unit() * 1e6;
    Json results = Json::array();
    auto add = [&](const char* group, const char* name, bool custom, double us, const std::string& ops, const char* cx) {
        Json j;
        j["group"] = group;
        j["name"] = name;
        j["custom"] = custom;
        j["micros"] = us;
        j["nsPerOp"] = us * 1000.0 / n;
        j["ops"] = ops;
        j["complexity"] = cx;
        results.push(std::move(j));
    };
    // ---- hashing
    {
        auto t0 = Clock::now();
        ChainedHashTable h(16);
        for (int i = 0; i < n; ++i) h.insert(keys[i], i);
        int out = 0;
        for (int i = 0; i < n; ++i) { h.find(keys[i], out); g_sink += out; }
        add("Hash table", "ChainedHashTable (custom)", true, usSince(t0),
            std::to_string(h.stats.probes) + " probes, " + std::to_string(h.stats.resizes) + " resizes", "O(1) avg");
    }
    {
        auto t0 = Clock::now();
        OpenAddressingHashTable h(16);
        for (int i = 0; i < n; ++i) h.insert(keys[i], i);
        int out = 0;
        for (int i = 0; i < n; ++i) { h.find(keys[i], out); g_sink += out; }
        add("Hash table", "OpenAddressingHashTable (custom)", true, usSince(t0),
            std::to_string(h.stats.probes) + " probes, " + std::to_string(h.stats.resizes) + " resizes", "O(1) avg");
    }
    {
        auto t0 = Clock::now();
        std::unordered_map<std::string, int> h;
        for (int i = 0; i < n; ++i) h[keys[i]] = i;
        for (int i = 0; i < n; ++i) g_sink += h.find(keys[i])->second;
        add("Hash table", "std::unordered_map", false, usSince(t0), "library", "O(1) avg");
    }
    // ---- heap
    {
        auto t0 = Clock::now();
        IndexedMinHeap h(n);
        for (int i = 0; i < n; ++i) h.push(i, nums[i]);
        while (!h.empty()) g_sink += h.pop();
        add("Priority queue", "IndexedMinHeap (custom)", true, usSince(t0),
            std::to_string(h.stats.comparisons) + " comparisons", "O(log n) per op");
    }
    {
        auto t0 = Clock::now();
        std::priority_queue<std::pair<double, int>, std::vector<std::pair<double, int>>, std::greater<>> h;
        for (int i = 0; i < n; ++i) h.push({nums[i], i});
        while (!h.empty()) { g_sink += h.top().second; h.pop(); }
        add("Priority queue", "std::priority_queue", false, usSince(t0), "library (no decrease-key)", "O(log n) per op");
    }
    // ---- ordered index
    {
        auto t0 = Clock::now();
        AvlTree<int, int> t;
        for (int i = 0; i < n; ++i) t.insert(static_cast<int>(nums[i]), i);
        for (int i = 0; i < n; ++i) { const int* v = t.find(static_cast<int>(nums[i])); if (v) g_sink += *v; }
        add("Ordered index", "AvlTree (custom)", true, usSince(t0),
            std::to_string(t.rotations) + " rotations, height " + std::to_string(t.height()), "O(log n)");
    }
    {
        auto t0 = Clock::now();
        std::map<int, int> t;
        for (int i = 0; i < n; ++i) t[static_cast<int>(nums[i])] = i;
        for (int i = 0; i < n; ++i) g_sink += t.find(static_cast<int>(nums[i]))->second;
        add("Ordered index", "std::map (red-black tree)", false, usSince(t0), "library", "O(log n)");
    }
    // ---- prefix search
    {
        Trie trie;
        for (int i = 0; i < n; ++i) trie.insert(keys[i], i);
        auto t0 = Clock::now();
        long long found = 0;
        for (int q = 0; q < 2000; ++q) {
            std::string pre = keys[(q * 7919) % n].substr(0, 8);
            found += static_cast<long long>(trie.autocomplete(pre, 10).size());
        }
        g_sink += found;
        double us = usSince(t0);
        Json j;
        add("Prefix search", "Trie autocomplete (custom), 2000 queries", true, us,
            std::to_string(trie.nodes()) + " nodes", "O(L + k)");
    }
    {
        auto t0 = Clock::now();
        long long found = 0;
        for (int q = 0; q < 2000; ++q) {
            std::string pre = keys[(q * 7919) % n].substr(0, 8);
            int got = 0;
            for (int i = 0; i < n && got < 10; ++i)
                if (keys[i].compare(0, pre.size(), pre) == 0) ++got;
            found += got;
        }
        g_sink += found;
        add("Prefix search", "Linear scan of std::vector, 2000 queries", false, usSince(t0), "library", "O(n * L)");
    }
    // ---- graph traversal: list vs matrix on a sparse random graph
    {
        int gv = std::min(n, 3000);
        Graph g;
        for (int i = 0; i < gv; ++i) g.addVertex();
        SplitMix64 gr(7);
        for (int i = 0; i < gv; ++i)
            for (int k = 0; k < 4; ++k) g.addEdge(i, static_cast<int>(gr.next() % static_cast<unsigned>(gv)), 1.0, 0);
        auto t0 = Clock::now();
        BfsResult br = bfs(g, {0});
        double listUs = usSince(t0);
        AdjacencyMatrix m(g);
        long long cells = 0;
        auto t1 = Clock::now();
        g_sink += static_cast<long long>(m.bfsOrder(0, cells).size());
        double matUs = usSince(t1);
        Json j1;
        j1["group"] = "Graph BFS";
        j1["name"] = "Adjacency list (custom), V=" + std::to_string(gv);
        j1["custom"] = true;
        j1["micros"] = listUs;
        j1["nsPerOp"] = listUs * 1000.0 / gv;
        j1["ops"] = std::to_string(br.edgesExamined) + " edges examined";
        j1["complexity"] = "O(V + E)";
        results.push(std::move(j1));
        Json j2;
        j2["group"] = "Graph BFS";
        j2["name"] = "Adjacency matrix (custom), V=" + std::to_string(gv);
        j2["custom"] = true;
        j2["micros"] = matUs;
        j2["nsPerOp"] = matUs * 1000.0 / gv;
        j2["ops"] = std::to_string(cells) + " cells scanned";
        j2["complexity"] = "O(V^2)";
        results.push(std::move(j2));
    }
    Json r;
    r["n"] = n;
    r["results"] = std::move(results);
    r["note"] = "Single run on this machine, release build. Absolute times vary; compare ratios within a group.";
    return r;
}

// ============================================================== complexity
Json Engine::complexity() const {
    Json rows = Json::array();
    auto row = [&](const char* structure, const char* operation, const char* time, const char* space, const char* usedFor) {
        Json j;
        j["structure"] = structure;
        j["operation"] = operation;
        j["time"] = time;
        j["space"] = space;
        j["usedFor"] = usedFor;
        rows.push(std::move(j));
    };
    row("Graph (adjacency list)", "add vertex / add edge", "O(1) amortised / O(out-degree)", "O(V + E)", "Topology editing, what-if changes");
    row("Graph (adjacency list)", "remove vertex", "O(V + E)", "-", "Decommissioning a device");
    row("BFS", "multi-source traversal", "O(V + E)", "O(V)", "Blast radius, hop layers, reachability");
    row("DFS", "traversal / cycle detection", "O(V + E)", "O(V)", "Exploration order, trust cycles (DC replication)");
    row("DFS (backtracking)", "enumerate simple paths <= k hops", "O(b^k) worst case, capped", "O(k)", "Path census, highest-exposure route");
    row("Dijkstra + indexed heap", "single/multi-source shortest path", "O((V + E) log V)", "O(V)", "Most probable attack path");
    row("Transposed graph + BFS", "reverse reachability", "O(V + E)", "O(V + E)", "Who can reach a database");
    row("Adjacency matrix", "BFS / Floyd-Warshall", "O(V^2) / O(V^3)", "O(V^2)", "DSA Lab comparison, entry-point matrix");
    row("Indexed min-heap", "push / extract-min / update-key", "O(log n)", "O(n)", "Investigation queue, Dijkstra, choke-point ranking");
    row("Indexed min-heap", "build (Floyd heapify)", "O(n)", "O(n)", "Vulnerability priority queue");
    row("Hash table (chaining)", "insert / find / erase", "O(1) average, O(n) worst", "O(n + m)", "Device-ID and hostname index");
    row("Hash table (open addressing)", "insert / find / erase", "O(1) average at load < 0.75", "O(m)", "IP-address index");
    row("AVL tree", "insert / erase / find", "O(log n)", "O(n)", "Device risk index, CVSS severity index");
    row("AVL tree", "range query / top-k", "O(log n + k)", "-", "Risk bands, vulnerability filters");
    row("Trie", "insert / erase / prefix count", "O(L)", "O(total chars x 41 pointers)", "Indicator search");
    row("Trie", "autocomplete", "O(L + explored subtree), stops at limit", "-", "Search box suggestions");
    row("Circular queue", "enqueue / dequeue", "O(1) amortised", "O(n)", "BFS frontier");
    row("Linked stack", "push / pop", "O(1)", "O(n)", "DFS, what-if undo history");
    row("Doubly linked list", "append / step forward or back", "O(1)", "O(n)", "Investigation replay timeline");
    Json r;
    r["rows"] = std::move(rows);
    return r;
}

} // namespace sentinel
