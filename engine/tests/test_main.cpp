// test_main.cpp — unit and integration tests for the custom data structures,
// the algorithms and the investigation engine. No external framework: a tiny
// CHECK macro records failures and the process exit code reports the result.
#include "sentinel/avl_tree.hpp"
#include "sentinel/engine.hpp"
#include "sentinel/graph.hpp"
#include "sentinel/hash_table.hpp"
#include "sentinel/json.hpp"
#include "sentinel/linear.hpp"
#include "sentinel/min_heap.hpp"
#include "sentinel/trie.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace sentinel;

static int g_checks = 0, g_failures = 0;
static const char* g_test = "";

#define CHECK(cond)                                                                  \
    do {                                                                             \
        ++g_checks;                                                                  \
        if (!(cond)) {                                                               \
            ++g_failures;                                                            \
            std::printf("  FAIL [%s] %s:%d  %s\n", g_test, __FILE__, __LINE__, #cond); \
        }                                                                            \
    } while (0)

#define CHECK_THROWS(expr)                     \
    do {                                       \
        bool threw = false;                    \
        try { expr; } catch (...) { threw = true; } \
        CHECK(threw);                          \
    } while (0)

struct TestCase {
    const char* name;
    std::function<void()> fn;
};
static std::vector<TestCase>& registry() {
    static std::vector<TestCase> r;
    return r;
}
struct Registrar {
    Registrar(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); }
};
#define TEST(name)                                     \
    static void name();                                \
    static Registrar reg_##name(#name, name);          \
    static void name()

// ======================================================== linear structures
TEST(queue_fifo_and_growth) {
    CircularQueue<int> q(2);
    CHECK(q.empty());
    for (int i = 0; i < 100; ++i) q.enqueue(i);
    CHECK(q.size() == 100);
    for (int i = 0; i < 50; ++i) CHECK(q.dequeue() == i);
    for (int i = 100; i < 130; ++i) q.enqueue(i);  // wrap around after growth
    for (int i = 50; i < 130; ++i) CHECK(q.dequeue() == i);
    CHECK(q.empty());
    CHECK_THROWS(q.dequeue());
}

TEST(stack_lifo) {
    LinkedStack<std::string> s;
    CHECK_THROWS(s.pop());
    s.push("a");
    s.push("b");
    s.push("c");
    CHECK(s.top() == "c");
    CHECK(s.pop() == "c");
    CHECK(s.pop() == "b");
    CHECK(s.size() == 1);
}

TEST(doubly_linked_list) {
    DoublyLinkedList<int> l;
    for (int i = 0; i < 10; ++i) l.pushBack(i);
    CHECK(l.at(0) == 0 && l.at(9) == 9 && l.at(7) == 7);
    l.popFront();
    CHECK(l.size() == 9 && l.head()->value == 1);
    int back = 9;
    for (auto* n = l.tail(); n; n = n->prev) CHECK(n->value == back--);
    CHECK_THROWS(l.at(99));
}

// ================================================================== heap
TEST(heap_empty_behaviour) {
    IndexedMinHeap h;
    CHECK(h.empty());
    CHECK_THROWS(h.pop());
    CHECK_THROWS(h.top());
    CHECK_THROWS(h.updateKey(3, 1.0));
    CHECK_THROWS(h.push(-1, 1.0));
}

TEST(heap_sorts_and_updates) {
    IndexedMinHeap h(4);
    std::vector<double> keys = {5, 3, 9, 1, 7, 3, 8, 2, 6, 4};
    for (int i = 0; i < static_cast<int>(keys.size()); ++i) h.push(i, keys[i]);
    CHECK_THROWS(h.push(2, 1.0));  // duplicate handle
    h.updateKey(2, 0.5);   // decrease: 9 -> 0.5
    h.updateKey(3, 10);    // increase: 1 -> 10
    h.remove(0);           // delete key 5
    std::vector<double> out;
    while (!h.empty()) out.push_back(h.keyOf(h.top())), h.pop();
    CHECK(std::is_sorted(out.begin(), out.end()));
    CHECK(out.front() == 0.5 && out.back() == 10);
    CHECK(out.size() == keys.size() - 1);
}

TEST(heap_tie_break_deterministic) {
    IndexedMinHeap h;
    h.push(7, 1.0);
    h.push(3, 1.0);
    h.push(5, 1.0);
    CHECK(h.pop() == 3);
    CHECK(h.pop() == 5);
    CHECK(h.pop() == 7);
}

TEST(heap_build_floyd) {
    IndexedMinHeap h;
    std::vector<int> hs;
    std::vector<double> ks;
    for (int i = 0; i < 31; ++i) { hs.push_back(i); ks.push_back((i * 17) % 31); }
    h.build(hs, ks);
    double prev = -1;
    while (!h.empty()) {
        double k = h.keyOf(h.top());
        CHECK(k >= prev);
        prev = k;
        h.pop();
    }
    CHECK_THROWS(h.build({1, 1}, {1.0, 2.0}));
}

// ================================================================ hashing
TEST(chained_hash_basic_and_resize) {
    ChainedHashTable t(2, 0.75);
    for (int i = 0; i < 200; ++i) CHECK(t.insert("dev-" + std::to_string(i), i));
    CHECK(t.size() == 200);
    CHECK(t.loadFactor() <= 0.75);
    CHECK(t.stats.resizes > 0);
    int v = -1;
    CHECK(t.find("dev-123", v) && v == 123);
    CHECK(!t.insert("dev-5", 555));  // duplicate key updates
    CHECK(t.find("dev-5", v) && v == 555);
    CHECK(t.erase("dev-5"));
    CHECK(!t.find("dev-5", v));
    CHECK(!t.erase("dev-5"));
    CHECK(t.size() == 199);
}

TEST(chained_hash_forced_collisions) {
    ChainedHashTable t(1, 100.0);  // single bucket: every insert collides
    t.autoResize = false;
    for (int i = 0; i < 10; ++i) t.insert("k" + std::to_string(i), i);
    CHECK(t.longestChain() == 10);
    CHECK(t.stats.collisions == 9);
    int v;
    for (int i = 0; i < 10; ++i) CHECK(t.find("k" + std::to_string(i), v) && v == i);
    CHECK(t.erase("k4") && !t.find("k4", v) && t.find("k9", v));
}

TEST(open_addressing_probing_and_tombstones) {
    OpenAddressingHashTable t(8, 0.75);
    t.autoResize = false;
    // Find keys that share a home bucket to force linear probing.
    std::vector<std::string> same;
    for (int i = 0; same.size() < 3; ++i) {
        std::string k = "ip-" + std::to_string(i);
        if (t.bucketOf(k) == 3) same.push_back(k);
    }
    for (int i = 0; i < 3; ++i) CHECK(t.insert(same[i], i));
    CHECK(t.stats.collisions >= 2);
    ProbeTrace tr = t.trace(same[2]);
    CHECK(tr.found && tr.visited.size() == 3);
    // Erase the middle key: the third must still be findable (tombstone keeps the chain).
    CHECK(t.erase(same[1]));
    int v = -1;
    CHECK(t.find(same[2], v) && v == 2);
    CHECK(t.tombstones() == 1);
    // Re-insert reuses the tombstone.
    CHECK(t.insert(same[1], 9));
    CHECK(t.tombstones() == 0);
    CHECK(t.find(same[1], v) && v == 9);
}

TEST(open_addressing_full_and_resize) {
    OpenAddressingHashTable fixed(4, 0.99);
    fixed.autoResize = false;
    for (int i = 0; i < 4; ++i) fixed.insert("x" + std::to_string(i), i);
    CHECK_THROWS(fixed.insert("x9", 9));
    OpenAddressingHashTable grow(4, 0.6);
    for (int i = 0; i < 500; ++i) grow.insert("x" + std::to_string(i), i);
    CHECK(grow.size() == 500 && grow.loadFactor() <= 0.6);
    int v;
    for (int i = 0; i < 500; i += 37) CHECK(grow.find("x" + std::to_string(i), v) && v == i);
}

// =================================================================== AVL
TEST(avl_rotations_all_four_cases) {
    std::vector<AvlRotation> log;
    auto run = [&](std::vector<int> keys) {
        AvlTree<int, int> t;
        t.rotationLog = &log;
        for (int k : keys) t.insert(k, k);
        CHECK(t.validate());
        return t.root()->key;
    };
    log.clear(); CHECK(run({30, 20, 10}) == 20); CHECK(log.size() == 1 && log[0].kind == "LL");
    log.clear(); CHECK(run({10, 20, 30}) == 20); CHECK(log.size() == 1 && log[0].kind == "RR");
    log.clear(); CHECK(run({30, 10, 20}) == 20); CHECK(log.size() == 1 && log[0].kind == "LR");
    log.clear(); CHECK(run({10, 30, 20}) == 20); CHECK(log.size() == 1 && log[0].kind == "RL");
}

TEST(avl_insert_erase_stays_balanced) {
    AvlTree<int, int> t;
    SplitMix64 rng(1);
    std::set<int> ref;
    for (int i = 0; i < 2000; ++i) {
        int k = rng.range(0, 999);
        if (rng.unit() < 0.6) { t.insert(k, k); ref.insert(k); }
        else { CHECK(t.erase(k) == (ref.erase(k) == 1)); }
    }
    CHECK(t.validate());
    CHECK(t.size() == ref.size());
    // height bound for AVL: h < 1.44 log2(n + 2)
    CHECK(t.height() <= static_cast<int>(1.45 * std::log2(static_cast<double>(t.size()) + 2)) + 1);
    std::vector<int> inorder;
    t.inorder([&](const int& k, const int&) { inorder.push_back(k); });
    CHECK(std::vector<int>(ref.begin(), ref.end()) == inorder);
    CHECK(!t.erase(5000));
    CHECK(t.find(5000) == nullptr);
}

TEST(avl_erase_with_two_children_and_range) {
    AvlTree<int, int> t;
    for (int k : {50, 30, 70, 20, 40, 60, 80, 35, 45}) t.insert(k, k * 10);
    CHECK(t.erase(30));  // two children
    CHECK(t.validate());
    CHECK(t.find(30) == nullptr && *t.find(35) == 350);
    std::vector<int> r;
    t.range(35, 60, [&](const int& k, const int&) { r.push_back(k); });
    CHECK((r == std::vector<int>{35, 40, 45, 50, 60}));
    std::vector<int> top;
    t.firstK(3, [&](const int& k, const int&) { top.push_back(k); });
    CHECK((top == std::vector<int>{20, 35, 40}));
    AvlTree<int, int> empty;
    CHECK(!empty.erase(1) && empty.height() == 0 && empty.validate());
}

// ================================================================== Trie
TEST(trie_autocomplete_and_erase) {
    Trie t;
    CHECK(t.insert("DC-01", 1));
    CHECK(t.insert("dc-02", 2));
    CHECK(t.insert("db-cust-01", 3));
    CHECK(!t.insert("dc-01", 1));  // same pair, case-insensitive
    CHECK(t.insert("dc-01", 9));   // second payload on the same word
    CHECK(t.countWithPrefix("dc") == 3);
    auto m = t.autocomplete("d", 10);
    CHECK(m.size() == 4);
    CHECK(m[0].word == "db-cust-01");  // lexicographic: 'b' < 'c'
    CHECK(t.autocomplete("zzz", 10).empty());  // missing prefix
    CHECK(t.autocomplete("", 2).size() == 2);  // limit respected
    std::size_t nodesBefore = t.nodes();
    CHECK(t.erase("db-cust-01", 3));
    CHECK(!t.erase("db-cust-01", 3));
    CHECK(t.nodes() < nodesBefore);  // branch pruned
    CHECK(!t.contains("db-cust-01"));
    CHECK(t.contains("DC-02"));
    CHECK(t.matchedPrefixLength("dc-9") == 3);
    CHECK(!t.insert("!!!", 1));  // nothing storable
}

// ================================================================= graph
TEST(graph_empty_and_invalid) {
    Graph g;
    CHECK(bfs(g, {0}).order.empty());
    CHECK(dijkstra(g, {}).settledOrder.empty());
    CHECK(findCycle(g).empty());
    int a = g.addVertex();
    CHECK(!g.addEdge(a, a, 1, 0));   // self loop
    CHECK(!g.addEdge(a, 5, 1, 0));   // missing vertex
    int b = g.addVertex();
    CHECK(!g.addEdge(a, b, -1, 0));  // negative weight rejected (Dijkstra precondition)
    CHECK(g.addEdge(a, b, 1, 0));
    CHECK(!g.addEdge(a, b, 2, 0));   // duplicate
    CHECK(g.edgeCount() == 1);
}

TEST(graph_bfs_dfs_disconnected) {
    Graph g;
    for (int i = 0; i < 6; ++i) g.addVertex();
    g.addEdge(0, 1, 1, 0);
    g.addEdge(1, 2, 1, 0);
    g.addEdge(0, 3, 1, 0);
    g.addEdge(4, 5, 1, 0);  // separate component
    BfsResult b = bfs(g, {0});
    CHECK(b.order.size() == 4);
    CHECK(b.hops[2] == 2 && b.hops[3] == 1 && b.hops[4] == -1);
    CHECK((reconstructPath(b.parent, 2, true) == std::vector<int>{0, 1, 2}));
    DfsResult d = dfs(g, 0);
    CHECK((d.order == std::vector<int>{0, 1, 2, 3}));
    CHECK(d.backEdges.empty());
    BfsResult multi = bfs(g, {0, 4});
    CHECK(multi.order.size() == 6);
}

TEST(graph_dijkstra_prefers_cheaper_longer_path) {
    Graph g;
    for (int i = 0; i < 4; ++i) g.addVertex();
    g.addEdge(0, 3, 10, 0);  // direct but expensive
    g.addEdge(0, 1, 1, 0);
    g.addEdge(1, 2, 1, 0);
    g.addEdge(2, 3, 1, 0);
    DijkstraResult r = dijkstra(g, {0});
    CHECK(std::fabs(r.dist[3] - 3) < 1e-9);
    CHECK((reconstructPath(r.parent, 3, true) == std::vector<int>{0, 1, 2, 3}));
    CHECK(r.decreaseKeys >= 1);  // 3 was first reached at cost 10, then improved
    BfsResult b = bfs(g, {0});
    CHECK(b.hops[3] == 1);  // BFS: fewest hops is the direct edge
}

TEST(graph_dijkstra_equal_costs_deterministic) {
    Graph g;
    for (int i = 0; i < 4; ++i) g.addVertex();
    g.addEdge(0, 1, 1, 0);
    g.addEdge(0, 2, 1, 0);
    g.addEdge(1, 3, 1, 0);
    g.addEdge(2, 3, 1, 0);
    DijkstraResult a = dijkstra(g, {0}), b = dijkstra(g, {0});
    CHECK(a.parent[3] == b.parent[3]);
    CHECK(a.parent[3] == 1);  // tie broken toward the lower vertex id, settled first
    CHECK(std::fabs(a.dist[3] - 2) < 1e-9);
}

TEST(graph_unreachable_destination) {
    Graph g;
    for (int i = 0; i < 3; ++i) g.addVertex();
    g.addEdge(0, 1, 1, 0);
    DijkstraResult r = dijkstra(g, {0});
    CHECK(r.dist[2] >= kInf);
    CHECK(reconstructPath(r.parent, 2, r.dist[2] < kInf).empty());
    CHECK(enumeratePaths(g, 0, 2, 5, 10, 100).totalFound == 0);
}

TEST(graph_cycle_detection) {
    Graph g;
    for (int i = 0; i < 4; ++i) g.addVertex();
    g.addEdge(0, 1, 1, 0);
    g.addEdge(1, 2, 1, 0);
    g.addEdge(2, 3, 1, 0);
    CHECK(findCycle(g).empty());
    g.addEdge(3, 1, 1, 0);
    std::vector<int> c = findCycle(g);
    CHECK(c.size() == 3);
    CHECK(std::find(c.begin(), c.end(), 0) == c.end());
    DfsResult d = dfs(g, 0);
    CHECK(d.backEdges.size() == 1 && d.backEdges[0].first == 3 && d.backEdges[0].second == 1);
}

TEST(graph_path_enumeration) {
    // Diamond with a shortcut: 0->1->3, 0->2->3, 0->3, 1->2
    Graph g;
    for (int i = 0; i < 4; ++i) g.addVertex();
    g.addEdge(0, 1, 1, 0);
    g.addEdge(0, 2, 1, 0);
    g.addEdge(0, 3, 1, 0);
    g.addEdge(1, 3, 1, 0);
    g.addEdge(2, 3, 1, 0);
    g.addEdge(1, 2, 1, 0);
    PathEnumeration all = enumeratePaths(g, 0, 3, 5, 100, 1000);
    CHECK(all.totalFound == 4);  // 0-3, 0-1-3, 0-2-3, 0-1-2-3
    CHECK(enumeratePaths(g, 0, 3, 1, 100, 1000).totalFound == 1);  // hop limit
    PathEnumeration capped = enumeratePaths(g, 0, 3, 5, 100, 2);
    CHECK(capped.truncated && capped.totalFound == 2);
}

TEST(graph_dynamic_updates) {
    Graph g;
    for (int i = 0; i < 4; ++i) g.addVertex();
    g.addEdge(0, 1, 1, 0);
    g.addEdge(1, 2, 1, 0);
    g.addEdge(2, 3, 1, 0);
    g.addEdge(3, 1, 1, 0);
    CHECK(bfs(g, {0}).order.size() == 4);
    g.findEdge(1, 2)->enabled = false;  // disable a connection
    CHECK(bfs(g, {0}).order.size() == 2);
    g.findEdge(1, 2)->enabled = true;
    CHECK(g.removeVertex(2));
    CHECK(!g.alive(2) && g.edgeCount() == 2);  // 1->2 and 2->3 gone
    CHECK(bfs(g, {0}).order.size() == 2);
    CHECK(!g.removeVertex(2));
    CHECK(g.removeEdge(0, 1) && !g.removeEdge(0, 1));
    int v = g.addVertex();
    CHECK(v == 4);  // ids are never reused
    Graph t;
    g.transposeInto(t);
    CHECK(t.findEdge(1, 3) != nullptr && t.findEdge(3, 1) == nullptr);
}

TEST(adjacency_matrix_matches_list) {
    Graph g;
    for (int i = 0; i < 5; ++i) g.addVertex();
    g.addEdge(0, 1, 2, 0);
    g.addEdge(1, 2, 2, 0);
    g.addEdge(0, 2, 5, 0);
    g.addEdge(2, 4, 1, 0);
    g.removeVertex(3);
    AdjacencyMatrix m(g);
    CHECK(m.n() == 4);
    long long cells = 0;
    CHECK(m.bfsOrder(0, cells).size() == bfs(g, {0}).order.size());
    CHECK(cells == 4LL * 4);  // every row scanned
    std::vector<double> d = m.floydWarshall();
    CHECK(std::fabs(d[m.indexOf(0) * m.n() + m.indexOf(4)] - 5) < 1e-9);  // 0-1-2-4 = 2+2+1
}

// ================================================================== JSON
TEST(json_roundtrip) {
    Json j = Json::parse("{\"a\":[1,2.5,\"x\\n\\u0041\"],\"b\":true,\"c\":null}");
    CHECK(j.get("a").at(1).asNumber() == 2.5);
    CHECK(j.get("a").at(2).asString() == "x\nA");
    CHECK(Json::parse(j.dump()).dump() == j.dump());
    CHECK_THROWS(Json::parse("{\"a\":}"));
    CHECK_THROWS(Json::parse("[1,2"));
}

// ================================================================ engine
TEST(engine_deterministic_dataset) {
    Engine a, b;
    CHECK(a.topology().dump() == b.topology().dump());
    Json t = a.topology();
    CHECK(t.integer("vertexCount") >= 40);
    // Duplicate device rejected
    Json spec;
    spec["id"] = "DC-01";
    CHECK_THROWS(a.addDevice(spec));
}

TEST(engine_scenario_a_investigation) {
    Engine e;
    e.loadScenario("A");
    Json inv = e.investigate(Json::object());
    CHECK(inv.get("lookup").at(0).boolean("found"));
    const Json& m = inv.get("metrics");
    CHECK(m.integer("reachable") > 10);
    CHECK(m.integer("criticalExposed") >= 4);
    CHECK(inv.get("paths").size() >= 4);
    // Paths are sorted by cost and the first ends at a crown jewel.
    double prev = -1;
    for (const auto& p : inv.get("paths").items()) {
        CHECK(p.num("cost") >= prev);
        prev = p.num("cost");
        CHECK(std::fabs(p.num("probability") - std::exp(-p.num("cost"))) < 1e-6);
    }
    // Queue is in non-increasing risk order (min-heap on 100 - risk).
    double last = 1e9;
    for (const auto& q : inv.get("queue").items()) {
        double s = q.get("risk").num("score");
        CHECK(s <= last + 1e-9);
        last = s;
    }
    // DC replication forms a cycle that DFS reports
    CHECK(inv.get("dfs").get("cycleExample").size() >= 2);
    CHECK(inv.get("narrative").size() >= 4);
    // Investigation is reproducible
    Engine e2;
    Json inv2 = e2.investigate(Json::object());
    CHECK(inv2.get("paths").dump() == inv.get("paths").dump());
}

TEST(engine_compare_paths_and_reachers) {
    Engine e;
    Json c = e.comparePaths("WS-FIN-01", "DB-FIN-01");
    CHECK(c.boolean("reachable"));
    const Json& routes = c.get("routes");
    CHECK(routes.size() == 3);
    // BFS route never has more hops than the Dijkstra route; Dijkstra never costs more than BFS.
    CHECK(routes.at(0).integer("hopCount") <= routes.at(1).integer("hopCount"));
    CHECK(routes.at(1).num("cost") <= routes.at(0).num("cost") + 1e-9);
    Json r = e.reachers("DB-CUST-01");
    CHECK(r.integer("count") > 10);
    bool portal = false;
    for (const auto& x : r.get("entryPoints").items()) portal = portal || x.str("id") == "WEB-PORTAL-01";
    CHECK(portal);
    CHECK_THROWS(e.comparePaths("WS-FIN-01", "WS-FIN-01"));
    CHECK_THROWS(e.comparePaths("NOPE", "DB-FIN-01"));
}

TEST(engine_unreachable_target) {
    Engine e;
    // INTERNET has no incoming connections, so nothing internal can reach it.
    Json c = e.comparePaths("WS-FIN-01", "INTERNET");
    CHECK(!c.boolean("reachable"));
}

TEST(engine_interventions_reduce_exposure_and_undo) {
    Engine e;
    e.loadScenario("C");
    e.investigate(Json::object());
    Json before = e.simulatorState().get("current");
    Json a;
    a["type"] = "patch";
    a["vuln"] = "CVE-2021-44228";
    Json r1 = e.applyIntervention(a);
    CHECK(r1.get("after").num("cheapestCost") >= r1.get("before").num("cheapestCost") - 1e-9);
    Json b;
    b["type"] = "isolate";
    b["device"] = "MAIL-GW-01";
    e.applyIntervention(b);
    Json c;
    c["type"] = "blockProtocol";
    c["fromSegment"] = "CORP";
    c["toSegment"] = "SRV";
    c["protocol"] = "SMB";
    e.applyIntervention(c);
    Json after = e.simulatorState().get("current");
    CHECK(after.integer("pathsToCrownJewels") < before.integer("pathsToCrownJewels"));
    CHECK(after.num("exposureIndex") < before.num("exposureIndex"));
    // Undo everything restores the original metrics exactly.
    e.undoIntervention();
    e.undoIntervention();
    e.undoIntervention();
    Json restored = e.simulatorState().get("current");
    CHECK(restored.dump() == before.dump());
    CHECK_THROWS(e.undoIntervention());
}

TEST(engine_add_firewall_and_undo) {
    Engine e;
    int before = e.topology().integer("vertexCount");
    Json a;
    a["type"] = "addFirewall";
    a["segment"] = "DATA";
    e.applyIntervention(a);
    CHECK(e.topology().integer("vertexCount") == before + 1);
    CHECK(e.lookup("FW-DATA-01").boolean("found"));
    e.undoIntervention();
    CHECK(e.topology().integer("vertexCount") == before);
    CHECK(!e.lookup("FW-DATA-01").boolean("found"));
}

TEST(engine_device_lifecycle_and_search) {
    Engine e;
    Json spec;
    spec["id"] = "APP-NEW-01";
    spec["ip"] = "10.20.0.99";
    spec["hostname"] = "appnew01.corp.northwind.local";
    spec["segment"] = "SRV";
    e.addDevice(spec);
    CHECK(e.lookup("10.20.0.99").boolean("found"));
    Json s = e.search("app-new", 5);
    CHECK(s.get("results").size() >= 1);
    Json conn;
    conn["from"] = "APP-NEW-01";
    conn["to"] = "DB-CUST-01";
    conn["protocol"] = "SQL";
    e.addConnection(conn);
    CHECK_THROWS(e.addConnection(conn));  // duplicate connection
    e.removeDevice("APP-NEW-01");
    CHECK(!e.lookup("10.20.0.99").boolean("found"));
    CHECK(e.search("app-new", 5).get("results").size() == 0);
    CHECK_THROWS(e.removeDevice("APP-NEW-01"));
    Json bad;
    bad["id"] = "X";
    bad["segment"] = "NOWHERE";
    CHECK_THROWS(e.addDevice(bad));
}

TEST(engine_vulnerability_index_and_risk) {
    Engine e;
    Json v = e.vulnerabilities(Json::object());
    double prev = 11;
    for (const auto& r : v.get("records").items()) {
        if (r.boolean("patched")) continue;
        CHECK(r.num("cvss") <= prev + 1e-9);  // AVL in-order = CVSS descending
        prev = r.num("cvss");
    }
    Json band;
    band["minCvss"] = 9.0;
    band["includePatched"] = false;
    for (const auto& r : e.vulnerabilities(band).get("records").items()) CHECK(r.num("cvss") >= 9.0);
    Json ex = e.explainDevice("DC-01");
    const Json& c = ex.get("risk").get("contributions");
    double sum = c.num("severity") + c.num("criticality") + c.num("reach") + c.num("kev") + c.num("exposure") + c.num("downstream");
    CHECK(std::fabs(sum - ex.get("risk").num("score")) < 0.11);  // score is the sum of its parts
}

TEST(engine_choke_points_and_report) {
    Engine e;
    e.investigate(Json::object());
    Json cp = e.chokePoints();
    CHECK(cp.boolean("active"));
    CHECK(cp.get("edges").size() > 0 || cp.get("nodes").size() > 0);
    Json rep = e.report();
    CHECK(rep.get("recommendations").size() > 0);
    CHECK(rep.get("timeline").size() > 0);
    // chokePoints must not leave the network modified
    Engine fresh;
    fresh.investigate(Json::object());
    CHECK(e.simulatorState().get("current").dump() == fresh.simulatorState().get("current").dump());
}

TEST(engine_protocol_errors) {
    Engine e;
    CHECK_THROWS(e.handle("doesNotExist", Json::object()));
    CHECK_THROWS(e.loadScenario("Z"));
    Json none;
    e.setCompromised("WS-FIN-01", false);
    CHECK_THROWS(e.investigate(none));  // nothing compromised
    Json q = e.ask("who can reach DB-CUST-01");
    CHECK(q.str("intent") == "reachers");
    CHECK(e.ask("hello").str("intent") == "help");
}

TEST(engine_labs) {
    Engine e;
    Json h;
    h["op"] = "reset";
    h["capacity"] = 4;
    e.labHash(h);
    Json ins;
    ins["op"] = "insert";
    ins["key"] = "10.0.0.7";
    Json r = e.labHash(ins);
    CHECK(r.get("chain").integer("size") == 4);  // 3 seeded keys + 1
    Json full;
    full["op"] = "insert";
    full["key"] = "10.0.0.8";
    CHECK_THROWS(e.labHash(full));  // 4-slot open table already full without resizing
    Json avl;
    avl["op"] = "sequence";
    avl["start"] = 100;
    Json ar = e.labAvl(avl);
    CHECK(ar.boolean("valid"));
    Json heap;
    heap["op"] = "pop";
    Json hr = e.labHeap(heap);
    CHECK(hr.get("last").num("key") == 8);
    Json trie;
    trie["op"] = "search";
    trie["word"] = "dc";
    CHECK(e.labTrie(trie).get("last").get("suggestions").size() == 2);
    Json bench;
    bench["n"] = 2000;
    CHECK(e.benchmark(bench).get("results").size() >= 9);
    CHECK(e.labMatrix().integer("vertices") > 0);
}

int main() {
    for (auto& t : registry()) {
        g_test = t.name;
        int before = g_failures;
        try {
            t.fn();
        } catch (const std::exception& ex) {
            ++g_failures;
            std::printf("  FAIL [%s] unexpected exception: %s\n", t.name, ex.what());
        }
        std::printf("%s %s\n", g_failures == before ? "[ ok ]" : "[FAIL]", t.name);
    }
    std::printf("\n%d checks, %d failures, %zu tests\n", g_checks, g_failures, registry().size());
    return g_failures == 0 ? 0 : 1;
}
