#include "sentinel/graph.hpp"

#include "sentinel/linear.hpp"
#include "sentinel/min_heap.hpp"

#include <algorithm>

namespace sentinel {

// ===================================================================== Graph
Graph::~Graph() { clear(); }

void Graph::clear() {
    for (auto& s : slots_) {
        Edge* e = s.head;
        while (e) {
            Edge* nx = e->next;
            delete e;
            e = nx;
        }
        s.head = nullptr;
    }
    slots_.clear();
    vertices_ = edges_ = 0;
}

int Graph::addVertex() {
    slots_.push_back({true, nullptr});
    ++vertices_;
    return static_cast<int>(slots_.size()) - 1;
}

bool Graph::removeVertex(int v) {
    if (!alive(v)) return false;
    // 1. Drop v's outgoing list.
    Edge* e = slots_[v].head;
    while (e) {
        Edge* nx = e->next;
        delete e;
        --edges_;
        e = nx;
    }
    slots_[v].head = nullptr;
    // 2. Drop every incoming edge u -> v (scan all lists).
    for (std::size_t u = 0; u < slots_.size(); ++u) {
        if (!slots_[u].alive) continue;
        Edge* prev = nullptr;
        Edge* cur = slots_[u].head;
        while (cur) {
            if (cur->to == v) {
                Edge* dead = cur;
                cur = cur->next;
                if (prev) prev->next = cur; else slots_[u].head = cur;
                delete dead;
                --edges_;
            } else {
                prev = cur;
                cur = cur->next;
            }
        }
    }
    slots_[v].alive = false;
    --vertices_;
    return true;
}

bool Graph::addEdge(int u, int v, double cost, int tag) {
    if (!alive(u) || !alive(v) || u == v || cost < 0) return false;
    if (findEdge(u, v)) return false;
    // Append at the tail so neighbour order = insertion order (deterministic
    // and matches the order the dataset declares connections).
    Edge* n = new Edge{v, cost, tag, true, nullptr};
    if (!slots_[u].head) {
        slots_[u].head = n;
    } else {
        Edge* t = slots_[u].head;
        while (t->next) t = t->next;
        t->next = n;
    }
    ++edges_;
    return true;
}

bool Graph::removeEdge(int u, int v) {
    if (!alive(u)) return false;
    Edge* prev = nullptr;
    for (Edge* e = slots_[u].head; e; prev = e, e = e->next) {
        if (e->to == v) {
            if (prev) prev->next = e->next; else slots_[u].head = e->next;
            delete e;
            --edges_;
            return true;
        }
    }
    return false;
}

Edge* Graph::findEdge(int u, int v) {
    if (!alive(u)) return nullptr;
    for (Edge* e = slots_[u].head; e; e = e->next)
        if (e->to == v) return e;
    return nullptr;
}

const Edge* Graph::findEdge(int u, int v) const {
    return const_cast<Graph*>(this)->findEdge(u, v);
}

int Graph::outDegree(int u) const {
    int d = 0;
    for (const Edge* e = firstEdge(u); e; e = e->next) ++d;
    return d;
}

int Graph::inDegree(int v) const {
    int d = 0;
    for (int u = 0; u < idBound(); ++u)
        for (const Edge* e = firstEdge(u); e; e = e->next)
            if (e->to == v) ++d;
    return d;
}

void Graph::transposeInto(Graph& out) const {
    out.clear();
    for (std::size_t i = 0; i < slots_.size(); ++i) {
        out.addVertex();
        if (!slots_[i].alive) {
            out.slots_[i].alive = false;
            --out.vertices_;
        }
    }
    for (int u = 0; u < idBound(); ++u)
        for (const Edge* e = firstEdge(u); e; e = e->next)
            if (e->enabled) out.addEdge(e->to, u, e->cost, e->tag);
}

// ======================================================================= BFS
BfsResult bfs(const Graph& g, const std::vector<int>& sources) {
    const int n = g.idBound();
    BfsResult r;
    r.hops.assign(n, -1);
    r.parent.assign(n, -1);
    CircularQueue<int> q(static_cast<std::size_t>(n > 0 ? n : 1));
    for (int s : sources) {
        if (!g.alive(s) || r.hops[s] != -1) continue;
        r.hops[s] = 0;
        q.enqueue(s);
    }
    while (!q.empty()) {
        int u = q.dequeue();
        r.order.push_back(u);
        for (const Edge* e = g.firstEdge(u); e; e = e->next) {
            ++r.edgesExamined;
            if (!e->enabled || r.hops[e->to] != -1) continue;
            r.hops[e->to] = r.hops[u] + 1;
            r.parent[e->to] = u;
            q.enqueue(e->to);
        }
    }
    return r;
}

// ======================================================================= DFS
DfsResult dfs(const Graph& g, int source) {
    const int n = g.idBound();
    DfsResult r;
    r.parent.assign(n, -1);
    if (!g.alive(source)) return r;
    // colour: 0 white (unseen), 1 grey (on stack), 2 black (finished)
    std::vector<int> colour(n, 0);
    // Stack frame = (vertex, next edge to explore) so we can resume a vertex
    // after returning from a child, exactly like the recursive version.
    struct Frame {
        int v;
        const Edge* next;
    };
    LinkedStack<Frame> st;
    colour[source] = 1;
    r.order.push_back(source);
    st.push({source, g.firstEdge(source)});
    while (!st.empty()) {
        Frame f = st.pop();
        const Edge* e = f.next;
        while (e && !e->enabled) e = e->next;
        if (!e) {
            colour[f.v] = 2;  // all neighbours done
            continue;
        }
        st.push({f.v, e->next});  // resume here later
        ++r.edgesExamined;
        int w = e->to;
        if (colour[w] == 0) {
            colour[w] = 1;
            r.parent[w] = f.v;
            r.order.push_back(w);
            r.treeEdges.push_back({f.v, w});
            st.push({w, g.firstEdge(w)});
        } else if (colour[w] == 1) {
            r.backEdges.push_back({f.v, w});
        }
    }
    return r;
}

// ================================================================== Dijkstra
DijkstraResult dijkstra(const Graph& g, const std::vector<int>& sources) {
    const int n = g.idBound();
    DijkstraResult r;
    r.dist.assign(n, kInf);
    r.parent.assign(n, -1);
    std::vector<char> settled(n, 0);
    IndexedMinHeap pq(n > 0 ? n : 1);
    for (int s : sources) {
        if (!g.alive(s) || r.dist[s] == 0) continue;
        r.dist[s] = 0;
        pq.push(s, 0);
    }
    while (!pq.empty()) {
        int u = pq.pop();
        settled[u] = 1;
        r.settledOrder.push_back(u);
        for (const Edge* e = g.firstEdge(u); e; e = e->next) {
            if (!e->enabled || settled[e->to]) continue;
            double nd = r.dist[u] + e->cost;
            if (nd < r.dist[e->to] - 1e-12) {
                ++r.relaxations;
                r.dist[e->to] = nd;
                r.parent[e->to] = u;
                if (pq.contains(e->to)) {
                    pq.updateKey(e->to, nd);
                    ++r.decreaseKeys;
                } else {
                    pq.push(e->to, nd);
                }
            }
        }
    }
    r.heapComparisons = pq.stats.comparisons;
    return r;
}

// ======================================================= simple-path search
namespace {
struct PathSearch {
    const Graph& g;
    int target;
    int maxHops;
    std::size_t storeLimit;
    long long countLimit;
    std::vector<char> onPath;
    std::vector<int> path;
    PathEnumeration out;

    void go(int u) {
        if (out.truncated) return;
        ++out.nodesExpanded;
        if (u == target) {
            ++out.totalFound;
            if (out.paths.size() < storeLimit) out.paths.push_back(path);
            if (out.totalFound >= countLimit) out.truncated = true;
            return;
        }
        if (static_cast<int>(path.size()) - 1 >= maxHops) return;
        for (const Edge* e = g.firstEdge(u); e; e = e->next) {
            if (!e->enabled || onPath[e->to]) continue;  // simple paths only
            onPath[e->to] = 1;
            path.push_back(e->to);
            go(e->to);
            path.pop_back();
            onPath[e->to] = 0;
            if (out.truncated) return;
        }
    }
};
} // namespace

PathEnumeration enumeratePaths(const Graph& g, int s, int t, int maxHops,
                               std::size_t storeLimit, long long countLimit) {
    PathSearch ps{g, t, maxHops, storeLimit, countLimit, std::vector<char>(g.idBound(), 0), {}, {}};
    if (!g.alive(s) || !g.alive(t)) return ps.out;
    ps.onPath[s] = 1;
    ps.path.push_back(s);
    ps.go(s);
    return ps.out;
}

// ============================================================ cycle finding
std::vector<int> findCycle(const Graph& g) {
    const int n = g.idBound();
    std::vector<int> colour(n, 0), parent(n, -1);
    struct Frame {
        int v;
        const Edge* next;
    };
    for (int s = 0; s < n; ++s) {
        if (!g.alive(s) || colour[s] != 0) continue;
        LinkedStack<Frame> st;
        colour[s] = 1;
        st.push({s, g.firstEdge(s)});
        while (!st.empty()) {
            Frame f = st.pop();
            const Edge* e = f.next;
            while (e && !e->enabled) e = e->next;
            if (!e) {
                colour[f.v] = 2;
                continue;
            }
            st.push({f.v, e->next});
            int w = e->to;
            if (colour[w] == 0) {
                colour[w] = 1;
                parent[w] = f.v;
                st.push({w, g.firstEdge(w)});
            } else if (colour[w] == 1) {
                // Back edge f.v -> w: the cycle is w ... f.v -> w
                std::vector<int> cyc;
                for (int x = f.v; x != w && x != -1; x = parent[x]) cyc.push_back(x);
                cyc.push_back(w);
                std::reverse(cyc.begin(), cyc.end());
                return cyc;
            }
        }
    }
    return {};
}

std::vector<int> reconstructPath(const std::vector<int>& parent, int target, bool reachable) {
    std::vector<int> p;
    if (!reachable || target < 0 || target >= static_cast<int>(parent.size())) return p;
    for (int v = target; v != -1; v = parent[v]) p.push_back(v);
    std::reverse(p.begin(), p.end());
    return p;
}

// ========================================================= AdjacencyMatrix
AdjacencyMatrix::AdjacencyMatrix(const Graph& g) : n_(0), w_(nullptr) {
    index_.assign(g.idBound(), -1);
    for (int v = 0; v < g.idBound(); ++v) {
        if (!g.alive(v)) continue;
        index_[v] = n_++;
        ids_.push_back(v);
    }
    w_ = new double[static_cast<std::size_t>(n_) * n_];
    for (int i = 0; i < n_ * n_; ++i) w_[i] = kInf;
    for (int u = 0; u < g.idBound(); ++u)
        for (const Edge* e = g.firstEdge(u); e; e = e->next)
            if (e->enabled) w_[index_[u] * n_ + index_[e->to]] = e->cost;
}

int AdjacencyMatrix::indexOf(int vertexId) const {
    return vertexId >= 0 && vertexId < static_cast<int>(index_.size()) ? index_[vertexId] : -1;
}

std::vector<int> AdjacencyMatrix::bfsOrder(int s, long long& cellsScanned) const {
    std::vector<int> order;
    cellsScanned = 0;
    if (s < 0 || s >= n_) return order;
    std::vector<char> seen(n_, 0);
    CircularQueue<int> q(static_cast<std::size_t>(n_));
    seen[s] = 1;
    q.enqueue(s);
    while (!q.empty()) {
        int u = q.dequeue();
        order.push_back(u);
        for (int v = 0; v < n_; ++v) {  // must scan the whole row: O(V)
            ++cellsScanned;
            if (w_[u * n_ + v] < kInf && !seen[v]) {
                seen[v] = 1;
                q.enqueue(v);
            }
        }
    }
    return order;
}

std::vector<double> AdjacencyMatrix::floydWarshall() const {
    std::vector<double> d(w_, w_ + static_cast<std::size_t>(n_) * n_);
    for (int i = 0; i < n_; ++i) d[i * n_ + i] = 0;
    for (int k = 0; k < n_; ++k)
        for (int i = 0; i < n_; ++i) {
            double dik = d[i * n_ + k];
            if (dik >= kInf) continue;
            for (int j = 0; j < n_; ++j) {
                double cand = dik + d[k * n_ + j];
                if (cand < d[i * n_ + j]) d[i * n_ + j] = cand;
            }
        }
    return d;
}

} // namespace sentinel
