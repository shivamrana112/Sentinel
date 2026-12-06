// graph.hpp — weighted, directed graph stored as an ADJACENCY LIST.
//
// Vertex v owns a singly-linked list of outgoing Edge nodes. A directed edge
// u -> v means "an attacker who controls u could attempt to move to v" over
// some protocol; the edge cost is -ln(p) where p is the estimated success
// probability of that hop (see risk.hpp), so lower cost = easier move.
//
// Vertex ids are stable: a removed vertex leaves a dead slot instead of
// shifting every other id (ids are referenced by the hash indexes, trie
// payloads and AVL records, so renumbering would invalidate all of them).
//
// Space: O(V + E).
//   addVertex ........ O(1) amortised
//   addEdge .......... O(out-degree(u))  (duplicate check)
//   removeEdge ....... O(out-degree(u))
//   removeVertex ..... O(V + E)          (must delete incoming edges everywhere)
//   neighbours of u .. O(out-degree(u))
#pragma once

#include <utility>
#include <vector>

namespace sentinel {

struct Edge {
    int to;
    double cost;   // non-negative weight used by Dijkstra
    int tag;       // id of the engine's edge record (protocol, technique, ...)
    bool enabled;  // disabled edges stay in the list but are not traversable
    Edge* next;
};

class Graph {
public:
    Graph() = default;
    ~Graph();
    Graph(const Graph&) = delete;
    Graph& operator=(const Graph&) = delete;

    int addVertex();
    bool removeVertex(int v);
    bool alive(int v) const { return v >= 0 && v < static_cast<int>(slots_.size()) && slots_[v].alive; }

    // Fails (returns false) for self loops, dead endpoints or a duplicate u->v.
    bool addEdge(int u, int v, double cost, int tag);
    bool removeEdge(int u, int v);
    Edge* findEdge(int u, int v);
    const Edge* findEdge(int u, int v) const;

    const Edge* firstEdge(int u) const { return alive(u) ? slots_[u].head : nullptr; }
    Edge* firstEdgeMutable(int u) { return alive(u) ? slots_[u].head : nullptr; }

    int idBound() const { return static_cast<int>(slots_.size()); }  // valid ids are < idBound
    int vertexCount() const { return vertices_; }
    int edgeCount() const { return edges_; }
    int outDegree(int u) const;
    int inDegree(int v) const;

    // New graph with every enabled edge reversed (v -> u). O(V + E).
    // Used for "who can reach this asset?" (reverse reachability).
    void transposeInto(Graph& out) const;
    void clear();

private:
    struct Slot {
        bool alive;
        Edge* head;
    };
    std::vector<Slot> slots_;  // auxiliary dynamic array of list heads
    int vertices_ = 0;
    int edges_ = 0;
};

// ----------------------------------------------------------------- algorithms
constexpr double kInf = 1e18;

struct BfsResult {
    std::vector<int> order;    // visit order
    std::vector<int> hops;     // hops from nearest source, -1 = unreachable
    std::vector<int> parent;   // BFS tree parent, -1 for sources / unreachable
    int edgesExamined = 0;
};

struct DfsResult {
    std::vector<int> order;            // discovery (pre-)order
    std::vector<int> parent;
    std::vector<std::pair<int, int>> treeEdges;
    std::vector<std::pair<int, int>> backEdges;  // edges closing a cycle
    int edgesExamined = 0;
};

struct DijkstraResult {
    std::vector<double> dist;  // kInf = unreachable
    std::vector<int> parent;
    std::vector<int> settledOrder;
    long long relaxations = 0;     // successful dist improvements
    long long decreaseKeys = 0;
    long long heapComparisons = 0;
};

struct PathEnumeration {
    std::vector<std::vector<int>> paths;  // stored paths (up to storeLimit)
    long long totalFound = 0;             // all simple paths found (up to countLimit)
    bool truncated = false;               // countLimit hit
    long long nodesExpanded = 0;
};

// Multi-source breadth-first search (sources all start at hop 0).
BfsResult bfs(const Graph& g, const std::vector<int>& sources);

// Iterative depth-first search with an explicit stack.
DfsResult dfs(const Graph& g, int source);

// Dijkstra with an indexed min-heap (decrease-key). Multi-source.
DijkstraResult dijkstra(const Graph& g, const std::vector<int>& sources);

// All simple paths s -> t with at most maxHops edges (backtracking DFS).
PathEnumeration enumeratePaths(const Graph& g, int s, int t, int maxHops,
                               std::size_t storeLimit, long long countLimit);

// Directed cycle detection (white/grey/black DFS). Returns one cycle or empty.
std::vector<int> findCycle(const Graph& g);

// Walks parent pointers back from `target`. Empty if target unreachable.
std::vector<int> reconstructPath(const std::vector<int>& parent, int target, bool reachable);

// ---------------------------------------------------- adjacency-matrix module
// Kept for the DSA Lab comparison: O(V^2) space, O(1) edge test,
// O(V^2) BFS because every row must be scanned.
class AdjacencyMatrix {
public:
    explicit AdjacencyMatrix(const Graph& g);  // compacts live vertex ids to 0..n-1
    ~AdjacencyMatrix() { delete[] w_; }
    AdjacencyMatrix(const AdjacencyMatrix&) = delete;
    AdjacencyMatrix& operator=(const AdjacencyMatrix&) = delete;

    int n() const { return n_; }
    double weight(int i, int j) const { return w_[i * n_ + j]; }  // kInf if absent
    bool hasEdge(int i, int j) const { return w_[i * n_ + j] < kInf; }
    int vertexId(int i) const { return ids_[i]; }
    int indexOf(int vertexId) const;

    std::vector<int> bfsOrder(int sourceIndex, long long& cellsScanned) const;
    // All-pairs cheapest cost, O(V^3).
    std::vector<double> floydWarshall() const;

private:
    int n_;
    double* w_;
    std::vector<int> ids_;
    std::vector<int> index_;  // vertex id -> matrix index or -1
};

} // namespace sentinel
