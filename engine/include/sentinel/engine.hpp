// engine.hpp — the Sentinel investigation engine.
//
// Owns every data structure and wires them to application features:
//
//   Graph (adjacency list) ....... network topology, attack-path algorithms
//   ChainedHashTable ............. device-ID and hostname index
//   OpenAddressingHashTable ...... IP-address index
//   Trie ......................... search / autocomplete of indicators
//   IndexedMinHeap ............... Dijkstra frontier, investigation queue,
//                                  vulnerability queue, choke-point ranking
//   AvlTree ...................... ordered device-risk and CVSS indexes
//   CircularQueue ................ BFS frontier
//   LinkedStack .................. DFS, what-if undo history
//   DoublyLinkedList ............. investigation event timeline (replay)
//   AdjacencyMatrix .............. DSA Lab comparison / Floyd-Warshall
//
// Every public method takes and returns Json so main.cpp can expose it over
// the line protocol unchanged.
#pragma once

#include "sentinel/avl_tree.hpp"
#include "sentinel/graph.hpp"
#include "sentinel/hash_table.hpp"
#include "sentinel/json.hpp"
#include "sentinel/linear.hpp"
#include "sentinel/min_heap.hpp"
#include "sentinel/model.hpp"
#include "sentinel/trie.hpp"

#include <chrono>
#include <memory>
#include <string>
#include <vector>

namespace sentinel {

class EngineError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// AVL key for the device risk index: highest score first, then id.
struct RiskKey {
    int scoreX10;
    std::string id;
};
struct RiskKeyLess {
    bool operator()(const RiskKey& a, const RiskKey& b) const {
        if (a.scoreX10 != b.scoreX10) return a.scoreX10 > b.scoreX10;
        return a.id < b.id;
    }
};
// AVL key for the vulnerability severity index: highest CVSS first, then record id.
struct SevKey {
    int cvssX10;
    int record;
};
struct SevKeyLess {
    bool operator()(const SevKey& a, const SevKey& b) const {
        if (a.cvssX10 != b.cvssX10) return a.cvssX10 > b.cvssX10;
        return a.record < b.record;
    }
};

struct TimelineEvent {
    int seq;
    long long tMs;
    std::string kind;   // compromise, discovery, paths, priority, change, intervention, scenario, report
    std::string title;
    std::string detail;
    Json data;          // structured payload (ids, metrics) for replay
};

struct SearchEntry {
    std::string kind;   // device | hostname | ip | vuln | technique | owner
    std::string label;
    int device = -1;    // vertex id, or -1
    int vuln = -1;      // catalogue index, or -1
    bool alive = true;
};

class Engine {
public:
    Engine();

    Json handle(const std::string& cmd, const Json& args);  // protocol dispatcher

    // ---- scenario / dataset
    Json loadScenario(const std::string& id);
    Json scenarios() const;

    // ---- topology
    Json topology() const;
    Json device(const std::string& key) const;
    Json lookup(const std::string& key) const;
    Json search(const std::string& prefix, int limit) const;
    Json addDevice(const Json& spec);
    Json removeDevice(const std::string& id);
    Json addConnection(const Json& spec);
    Json removeConnection(const std::string& from, const std::string& to);
    Json setConnectionEnabled(const std::string& from, const std::string& to, bool enabled);
    Json updateDevice(const Json& spec);

    // ---- investigation
    Json setCompromised(const std::string& id, bool value);
    Json investigate(const Json& args);
    Json traverse(const std::string& algo, const std::string& source) const;
    Json comparePaths(const std::string& source, const std::string& target) const;
    Json reachers(const std::string& target) const;
    Json blastRadius() const;
    Json vulnerabilities(const Json& args) const;
    Json chokePoints();
    Json riskIndex(const Json& args) const;
    Json explainDevice(const std::string& id) const;
    Json ask(const std::string& question) const;

    // ---- what-if
    Json applyIntervention(const Json& args);
    Json undoIntervention();
    Json simulatorState() const;
    Json setBaseline();

    // ---- history / reporting
    Json events() const;
    Json report();
    Json overview() const;

    // ---- DSA lab
    Json labHash(const Json& args);
    Json labAvl(const Json& args);
    Json labHeap(const Json& args);
    Json labTrie(const Json& args);
    Json labMatrix() const;
    Json benchmark(const Json& args) const;
    Json complexity() const;

private:
    // dataset construction (dataset.cpp)
    void buildEnterprise();
    int defineVuln(const VulnDef& d);
    int vulnDefIndex(const std::string& id) const;
    int putDevice(Device d);
    int attachVuln(int vid, const std::string& vulnId, bool patched = false);
    int connect(const std::string& from, const std::string& to, const std::string& protocol,
                const std::string& technique = "", double baseP = -1);
    void layoutDevices();
    void resetState();

    // indexes
    void indexDevice(const Device& d);
    void unindexDevice(const Device& d);
    int addSearchEntry(const std::string& kind, const std::string& label, int device, int vuln);
    int resolve(const std::string& key) const;          // id / ip / hostname -> vid, or -1
    int require(const std::string& key) const;          // throws if unknown
    const Device& dev(int vid) const { return devices_.at(vid); }

    // weights & scoring
    void recomputeEdge(Connection& c);
    void recomputeAllEdges();
    void syncEdgeToGraph(const Connection& c);
    std::vector<int> compromisedSet() const;
    std::vector<int> crownJewels() const;
    double maxOpenCvss(int vid, bool* kev = nullptr) const;
    std::vector<int> downstreamCounts() const;
    RiskBreakdown riskOf(int vid, const DijkstraResult* dj, const std::vector<int>& downstream) const;
    void refreshRisk(std::vector<AvlRotation>* rotations);  // updates AVL risk index
    Json riskJson(const RiskBreakdown& r) const;

    // analysis helpers (analysis.cpp)
    struct Metrics {
        int reachable = 0, critical = 0, vulnerable = 0, segments = 0, paths = 0;
        double bestCost = kInf;  // cheapest path cost to any crown jewel
        double exposureScore = 0;
    };
    Metrics computeMetrics() const;
    Json metricsJson(const Metrics& m) const;
    Json pathJson(const std::vector<int>& path) const;
    Json deviceBrief(int vid) const;
    Json connectionJson(const Connection& c) const;
    Connection* connectionBetween(int u, int v);
    const Connection* connectionBetween(int u, int v) const;
    std::vector<int> outgoingConnections(int vid) const;
    std::vector<int> incomingConnections(int vid) const;
    std::vector<std::string> narrative(const Json& inv) const;

    // timeline
    void record(const std::string& kind, const std::string& title, const std::string& detail, Json data = Json());

    // ---------------------------------------------------------------- state
    Graph graph_;
    std::vector<Device> devices_;          // indexed by vertex id
    std::vector<Connection> connections_;  // indexed by connection id
    std::vector<VulnDef> catalogue_;
    std::vector<VulnRecord> vulnRecords_;
    std::vector<Segment> segments_;
    std::vector<SearchEntry> searchEntries_;

    std::unique_ptr<ChainedHashTable> idIndex_;
    std::unique_ptr<ChainedHashTable> hostIndex_;
    std::unique_ptr<OpenAddressingHashTable> ipIndex_;
    std::unique_ptr<ChainedHashTable> vulnIdIndex_;  // catalogue id -> index
    std::unique_ptr<Trie> trie_;
    std::unique_ptr<AvlTree<RiskKey, int, RiskKeyLess>> riskTree_;
    std::unique_ptr<AvlTree<SevKey, int, SevKeyLess>> sevTree_;
    std::vector<int> riskKeyOf_;  // vid -> scoreX10 currently stored in riskTree_, or INT_MIN

    struct UndoRecord {
        std::string kind;
        std::string label;
        Json args;
        std::vector<int> touchedConnections;   // connections whose userDisabled we flipped
        std::vector<int> touchedVulns;          // vuln records we patched
        std::vector<int> inspectedConnections;  // connections marked inspected
        std::string deviceId;
        std::string previousStatus;
        int previousCriticality = 0;
        bool previousHardened = false;
        int addedDevice = -1;
    };
    std::unique_ptr<LinkedStack<UndoRecord>> undo_;
    std::unique_ptr<DoublyLinkedList<TimelineEvent>> timeline_;
    int eventSeq_ = 0;
    std::chrono::steady_clock::time_point started_;

    bool hasBaseline_ = false;
    Metrics baseline_;
    Json baselineDist_;  // per crown jewel cheapest cost at baseline
    std::string scenario_ = "A";
    bool investigated_ = false;
    Json lastInvestigation_;
    int firewallCounter_ = 0;

    // DSA lab sandboxes (independent from the live network)
    std::unique_ptr<ChainedHashTable> labChain_;
    std::unique_ptr<OpenAddressingHashTable> labOpen_;
    std::unique_ptr<AvlTree<int, int>> labAvl_;
    std::unique_ptr<IndexedMinHeap> labHeap_;
    std::vector<double> labHeapKeys_;
    int labHeapNext_ = 0;
    std::unique_ptr<Trie> labTrie_;
};

} // namespace sentinel
