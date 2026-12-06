// analysis.cpp — the investigation workflow, attack-path comparison, blast
// radius, choke points, the what-if simulator and report generation.
#include "sentinel/engine.hpp"

#include <algorithm>
#include <cctype>
#include <climits>
#include <functional>
#include <cstdio>
#include <set>

namespace sentinel {

namespace {
std::string fmt(double v, int decimals = 2) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.*f", decimals, v);
    return buf;
}
std::string pct(double p) { return fmt(p * 100.0, p < 0.1 ? 1 : 0) + "%"; }

constexpr int kPathHopLimit = 6;        // DFS path census depth bound
constexpr long long kPathCountCap = 5000;  // per source/target pair

std::string lower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}
bool contains(const std::string& hay, const char* needle) { return hay.find(needle) != std::string::npos; }
} // namespace

// ======================================================== path presentation
Json Engine::pathJson(const std::vector<int>& path) const {
    Json j;
    Json nodes = Json::array();
    Json hops = Json::array();
    double cost = 0;
    double maxCvss = 0;
    std::string chain;
    for (std::size_t i = 0; i < path.size(); ++i) {
        nodes.push(deviceBrief(path[i]));
        if (i > 0) {
            maxCvss = std::max(maxCvss, maxOpenCvss(path[i]));
            const Connection* c = connectionBetween(path[i - 1], path[i]);
            if (c) {
                cost += c->cost;
                hops.push(connectionJson(*c));
                if (!chain.empty()) chain += " > ";
                chain += c->technique;
            }
        }
    }
    j["nodes"] = std::move(nodes);
    j["hops"] = std::move(hops);
    j["hopCount"] = static_cast<long long>(path.empty() ? 0 : path.size() - 1);
    j["cost"] = cost;
    j["probability"] = std::exp(-cost);
    j["maxCvss"] = maxCvss;
    j["techniqueChain"] = chain;
    if (!path.empty()) {
        j["source"] = devices_[path.front()].id;
        j["target"] = devices_[path.back()].id;
    }
    return j;
}

// =================================================================== metrics
Engine::Metrics Engine::computeMetrics() const {
    Metrics m;
    std::vector<int> src = compromisedSet();
    if (src.empty()) return m;
    BfsResult b = bfs(graph_, src);
    DijkstraResult dj = dijkstra(graph_, src);
    std::set<std::string> segs;
    double weighted = 0, total = 0;
    std::vector<char> isSource(graph_.idBound(), 0);
    for (int s : src) isSource[s] = 1;
    for (const Device& d : devices_) {
        if (!d.alive) continue;
        total += d.criticality;
        if (dj.dist[d.vid] < kInf) weighted += d.criticality * std::exp(-dj.dist[d.vid]);
    }
    for (int v : b.order) {
        if (isSource[v]) continue;
        ++m.reachable;
        segs.insert(devices_[v].segment);
        if (devices_[v].criticality >= 5) {
            ++m.critical;
            m.bestCost = std::min(m.bestCost, dj.dist[v]);
        }
        if (maxOpenCvss(v) >= 7.0) ++m.vulnerable;
    }
    m.segments = static_cast<int>(segs.size());
    for (int t : crownJewels()) {
        if (isSource[t] || b.hops[t] < 0) continue;
        for (int s : src) {
            PathEnumeration pe = enumeratePaths(graph_, s, t, kPathHopLimit, 0, kPathCountCap);
            m.paths += static_cast<int>(pe.totalFound);
        }
    }
    m.exposureScore = total > 0 ? std::round(1000.0 * weighted / total) / 10.0 : 0;
    return m;
}

Json Engine::metricsJson(const Metrics& m) const {
    Json j;
    j["reachable"] = m.reachable;
    j["criticalExposed"] = m.critical;
    j["vulnerableReachable"] = m.vulnerable;
    j["segmentsAffected"] = m.segments;
    j["pathsToCrownJewels"] = m.paths;
    j["cheapestCost"] = m.bestCost < kInf ? Json(m.bestCost) : Json();
    j["cheapestProbability"] = m.bestCost < kInf ? std::exp(-m.bestCost) : 0.0;
    j["exposureIndex"] = m.exposureScore;
    return j;
}

// ============================================================== investigate
Json Engine::investigate(const Json& args) {
    std::string src = args.str("source");
    if (!src.empty()) {
        int v = require(src);
        if (devices_[v].status != "compromised") setCompromised(devices_[v].id, true);
    }
    std::vector<int> sources = compromisedSet();
    if (sources.empty())
        throw EngineError("No device is marked as compromised. Select a device and mark it compromised first.");

    Json inv;
    inv["scenario"] = scenario_;
    inv["disclaimer"] =
        "Simulated analysis of a synthetic network. Reachable systems are POTENTIAL attacker movement, "
        "not observed intrusions.";

    // ---- Step 1: resolve the compromised devices through the hash index
    Json lookups = Json::array();
    for (int s : sources) {
        ProbeTrace t = idIndex_->trace(devices_[s].id);
        Json l;
        l["key"] = devices_[s].id;
        l["bucket"] = static_cast<long long>(t.homeBucket);
        l["comparisons"] = static_cast<long long>(t.visited.size());
        l["capacity"] = static_cast<long long>(idIndex_->capacity());
        l["loadFactor"] = idIndex_->loadFactor();
        l["found"] = t.found;
        lookups.push(std::move(l));
    }
    inv["lookup"] = std::move(lookups);
    Json srcList = Json::array();
    for (int s : sources) srcList.push(deviceBrief(s));
    inv["sources"] = std::move(srcList);

    // ---- Step 2: BFS — blast radius in hop layers
    BfsResult b = bfs(graph_, sources);
    Json bfsJ;
    Json order = Json::array();
    for (int v : b.order) order.push(devices_[v].id);
    bfsJ["order"] = std::move(order);
    int maxHop = 0;
    for (int v : b.order) maxHop = std::max(maxHop, b.hops[v]);
    Json layers = Json::array();
    for (int h = 0; h <= maxHop; ++h) {
        Json layer = Json::array();
        for (int v : b.order) if (b.hops[v] == h) layer.push(devices_[v].id);
        layers.push(std::move(layer));
    }
    bfsJ["layers"] = std::move(layers);
    Json parents;
    for (int v : b.order) if (b.parent[v] >= 0) parents[devices_[v].id] = devices_[b.parent[v]].id;
    bfsJ["parent"] = std::move(parents);
    bfsJ["edgesExamined"] = b.edgesExamined;
    inv["bfs"] = std::move(bfsJ);

    // ---- Step 3: DFS from the first source — depth-first exploration + cycles
    DfsResult d = dfs(graph_, sources.front());
    Json dfsJ;
    Json dorder = Json::array();
    for (int v : d.order) dorder.push(devices_[v].id);
    dfsJ["order"] = std::move(dorder);
    Json back = Json::array();
    for (auto& e : d.backEdges) {
        Json p = Json::array();
        p.push(devices_[e.first].id);
        p.push(devices_[e.second].id);
        back.push(std::move(p));
    }
    dfsJ["backEdges"] = std::move(back);
    dfsJ["treeEdges"] = static_cast<long long>(d.treeEdges.size());
    dfsJ["edgesExamined"] = d.edgesExamined;
    std::vector<int> cyc = findCycle(graph_);
    Json cycJ = Json::array();
    for (int v : cyc) cycJ.push(devices_[v].id);
    dfsJ["cycleExample"] = std::move(cycJ);
    inv["dfs"] = std::move(dfsJ);

    // ---- Step 4: Dijkstra — most probable path to every crown jewel
    DijkstraResult dj = dijkstra(graph_, sources);
    Json djJ;
    djJ["relaxations"] = dj.relaxations;
    djJ["decreaseKeys"] = dj.decreaseKeys;
    djJ["heapComparisons"] = dj.heapComparisons;
    Json settled = Json::array();
    for (int v : dj.settledOrder) settled.push(devices_[v].id);
    djJ["settledOrder"] = std::move(settled);
    Json dist;
    for (int v : dj.settledOrder) dist[devices_[v].id] = dj.dist[v];
    djJ["dist"] = std::move(dist);
    inv["dijkstra"] = std::move(djJ);

    std::vector<char> isSource(graph_.idBound(), 0);
    for (int s : sources) isSource[s] = 1;

    struct Target { int v; double cost; };
    std::vector<Target> targets;
    for (int t : crownJewels())
        if (!isSource[t] && dj.dist[t] < kInf) targets.push_back({t, dj.dist[t]});
    std::sort(targets.begin(), targets.end(), [](const Target& a, const Target& b2) {
        return a.cost != b2.cost ? a.cost < b2.cost : a.v < b2.v;
    });
    Json paths = Json::array();
    for (const Target& t : targets) {
        Json p = pathJson(reconstructPath(dj.parent, t.v, true));
        // DFS path census for this crown jewel
        long long count = 0;
        bool trunc = false;
        for (int s : sources) {
            PathEnumeration pe = enumeratePaths(graph_, s, t.v, kPathHopLimit, 0, kPathCountCap);
            count += pe.totalFound;
            trunc = trunc || pe.truncated;
        }
        p["alternativePaths"] = count;
        p["censusTruncated"] = trunc;
        p["bfsHops"] = b.hops[t.v];
        paths.push(std::move(p));
    }
    inv["paths"] = std::move(paths);

    // ---- Step 5 + 6: risk-rank reachable devices with the min-heap
    std::vector<int> down = downstreamCounts();
    IndexedMinHeap heap(graph_.idBound());
    std::vector<HeapMove> moves;
    heap.moveLog = &moves;
    Json heapTrace = Json::array();
    std::vector<RiskBreakdown> risk(graph_.idBound());
    auto snapshot = [&]() {
        Json arr = Json::array();
        for (int i = 0; i < heap.size(); ++i) {
            Json e;
            e["id"] = devices_[heap.at(i)].id;
            e["key"] = heap.keyOf(heap.at(i));
            arr.push(std::move(e));
        }
        return arr;
    };
    auto movesJson = [&]() {
        Json mv = Json::array();
        for (auto& m : moves) {
            Json p = Json::array();
            p.push(m.i);
            p.push(m.j);
            mv.push(std::move(p));
        }
        moves.clear();
        return mv;
    };
    for (int v : b.order) {
        if (isSource[v]) continue;
        risk[v] = riskOf(v, &dj, down);
        heap.push(v, std::round((100.0 - risk[v].score) * 10) / 10);  // min key = most urgent
        Json step;
        step["op"] = "insert";
        step["id"] = devices_[v].id;
        step["key"] = heap.keyOf(v);
        step["moves"] = movesJson();
        step["array"] = snapshot();
        heapTrace.push(std::move(step));
    }
    Json queue = Json::array();
    int rank = 0;
    while (!heap.empty() && rank < 12) {
        int v = heap.pop();
        ++rank;
        Json step;
        step["op"] = "extract-min";
        step["id"] = devices_[v].id;
        step["key"] = std::round((100.0 - risk[v].score) * 10) / 10;
        step["moves"] = movesJson();
        step["array"] = snapshot();
        heapTrace.push(std::move(step));
        Json q = deviceBrief(v);
        q["rank"] = rank;
        q["risk"] = riskJson(risk[v]);
        q["cost"] = dj.dist[v];
        q["probability"] = std::exp(-dj.dist[v]);
        q["hops"] = b.hops[v];
        queue.push(std::move(q));
    }
    Json heapJ;
    heapJ["trace"] = std::move(heapTrace);
    heapJ["comparisons"] = heap.stats.comparisons;
    heapJ["swaps"] = heap.stats.swaps;
    heapJ["remaining"] = heap.size();
    inv["queue"] = std::move(queue);
    inv["heap"] = std::move(heapJ);

    // Vulnerability queue: build all keys at once with Floyd's heapify (O(n)).
    std::vector<int> handles;
    std::vector<double> keys;
    for (const VulnRecord& rec : vulnRecords_) {
        if (!rec.alive || rec.patched || !graph_.alive(rec.device)) continue;
        if (b.hops[rec.device] < 0 || isSource[rec.device]) continue;
        const VulnDef& def = catalogue_[rec.def];
        const Device& dv = devices_[rec.device];
        double pr = vulnPriority(def.cvss, dv.criticality / 5.0, std::exp(-dj.dist[rec.device]), def.kev, dv.exposure);
        handles.push_back(rec.id);
        keys.push_back(100.0 - pr);
    }
    IndexedMinHeap vheap(static_cast<int>(vulnRecords_.size()) + 1);
    vheap.build(handles, keys);
    Json vq = Json::array();
    while (!vheap.empty() && vq.size() < 10) {
        double key = vheap.keyOf(vheap.top());
        int r = vheap.pop();
        const VulnRecord& rec = vulnRecords_[r];
        const VulnDef& def = catalogue_[rec.def];
        Json j;
        j["record"] = r;
        j["vuln"] = def.id;
        j["name"] = def.name;
        j["device"] = devices_[rec.device].id;
        j["cvss"] = def.cvss;
        j["kev"] = def.kev;
        j["priority"] = std::round((100.0 - key) * 10) / 10;
        vq.push(std::move(j));
    }
    inv["vulnQueue"] = std::move(vq);
    Json vqStats;
    vqStats["built"] = static_cast<long long>(handles.size());
    vqStats["heapifyComparisons"] = vheap.stats.comparisons;
    vqStats["swaps"] = vheap.stats.swaps;
    inv["vulnHeap"] = std::move(vqStats);

    // ---- Step 7: update the AVL risk index
    std::vector<AvlRotation> rotations;
    long long rotBefore = riskTree_->rotations;
    refreshRisk(&rotations);
    Json avlJ;
    Json rots = Json::array();
    for (const auto& r : rotations) {
        Json j;
        j["kind"] = r.kind;
        j["pivot"] = r.pivot;
        j["during"] = r.during;
        rots.push(std::move(j));
    }
    avlJ["rotations"] = std::move(rots);
    avlJ["rotationCount"] = riskTree_->rotations - rotBefore;
    avlJ["height"] = riskTree_->height();
    avlJ["size"] = static_cast<long long>(riskTree_->size());
    Json top = Json::array();
    riskTree_->firstK(8, [&](const RiskKey& k, int vid) {
        Json t;
        t["id"] = k.id;
        t["score"] = k.scoreX10 / 10.0;
        t["name"] = devices_[vid].name;
        top.push(std::move(t));
    });
    avlJ["top"] = std::move(top);
    inv["avl"] = std::move(avlJ);

    // ---- Step 8: classification
    Json cls;
    Json comp = Json::array(), reach = Json::array(), vuln = Json::array(), crit = Json::array();
    for (int s : sources) comp.push(devices_[s].id);
    for (int v : b.order) {
        if (isSource[v]) continue;
        reach.push(devices_[v].id);
        if (maxOpenCvss(v) >= 7.0) vuln.push(devices_[v].id);
        if (devices_[v].criticality >= 5) crit.push(devices_[v].id);
    }
    cls["compromised"] = std::move(comp);
    cls["reachable"] = std::move(reach);
    cls["vulnerable"] = std::move(vuln);
    cls["criticalExposed"] = std::move(crit);
    inv["classification"] = std::move(cls);

    Metrics m = computeMetrics();
    inv["metrics"] = metricsJson(m);
    inv["blast"] = blastRadius();

    // ---- Step 9: explanation
    Json story = Json::array();
    for (auto& s : narrative(inv)) story.push(s);
    inv["narrative"] = std::move(story);

    // Timeline
    Json evData;
    evData["reachable"] = m.reachable;
    evData["critical"] = m.critical;
    std::string srcNames;
    for (int s : sources) srcNames += (srcNames.empty() ? "" : ", ") + devices_[s].id;
    record("discovery", "BFS reached " + std::to_string(m.reachable) + " devices",
           "Breadth-first search from " + srcNames + " over " + std::to_string(inv.get("bfs").get("edgesExamined").asInt()) +
               " edges; " + std::to_string(m.segments) + " segments affected.",
           evData);
    if (!targets.empty()) {
        Json pd;
        pd["paths"] = m.paths;
        pd["target"] = devices_[targets.front().v].id;
        record("paths", "Most probable path to " + devices_[targets.front().v].id + " found",
               "Dijkstra: cost " + fmt(targets.front().cost) + ", success likelihood " + pct(std::exp(-targets.front().cost)) +
                   ". DFS census: " + std::to_string(m.paths) + " simple paths (<= " + std::to_string(kPathHopLimit) +
                   " hops) to crown jewels.",
               pd);
    }
    if (inv.get("queue").size() > 0) {
        const Json& first = inv.get("queue").at(0);
        Json qd;
        qd["top"] = first.str("id");
        record("priority", "Investigation queue ranked",
               "Min-heap extract-min order starts with " + first.str("id") + " (risk " +
                   fmt(first.get("risk").num("score"), 1) + ").",
               qd);
    }
    lastInvestigation_ = inv;
    investigated_ = true;
    if (!hasBaseline_) setBaseline();
    return inv;
}

std::vector<std::string> Engine::narrative(const Json& inv) const {
    std::vector<std::string> out;
    const Json& m = inv.get("metrics");
    std::string srcs;
    for (const auto& s : inv.get("sources").items()) srcs += (srcs.empty() ? "" : ", ") + s.str("id");
    out.push_back("Starting from the simulated compromise of " + srcs + ", breadth-first search finds " +
                  std::to_string(m.integer("reachable")) + " devices an attacker could potentially reach, across " +
                  std::to_string(m.integer("segmentsAffected")) + " network segments.");
    int crit = m.integer("criticalExposed");
    if (crit == 0) {
        out.push_back("No crown-jewel asset (criticality 5) is reachable with the current connections.");
    } else {
        out.push_back(std::to_string(crit) + " crown-jewel assets are potentially exposed. Across them, a depth-first census counts " +
                      std::to_string(m.integer("pathsToCrownJewels")) + " distinct simple paths of up to " +
                      std::to_string(kPathHopLimit) + " hops, so fixing a single route will not remove the exposure.");
    }
    const Json& paths = inv.get("paths");
    if (paths.size() > 0) {
        const Json& p = paths.at(0);
        std::string route;
        for (const auto& n : p.get("nodes").items()) route += (route.empty() ? "" : " -> ") + n.str("id");
        out.push_back("The most probable route reaches " + p.str("target") + ": " + route + ". Its estimated success likelihood is " +
                      pct(p.num("probability")) + " (path cost " + fmt(p.num("cost")) + ", techniques " +
                      p.str("techniqueChain") + ").");
        for (const auto& h : p.get("hops").items()) {
            if (h.get("enablingVulns").size() > 0) {
                out.push_back("The hop " + h.str("from") + " -> " + h.str("to") + " is made easier by " +
                              h.get("enablingVulns").at(0).asString() + " on " + h.str("to") +
                              " (success likelihood raised to " + pct(h.num("p")) + ").");
                break;
            }
        }
    }
    const Json& q = inv.get("queue");
    if (q.size() > 0) {
        const Json& t = q.at(0);
        out.push_back("Investigate " + t.str("id") + " (" + t.str("name") + ") first: risk " +
                      fmt(t.get("risk").num("score"), 1) + "/100, recommended action \"" +
                      t.get("risk").str("action") + "\".");
    }
    const Json& vq = inv.get("vulnQueue");
    if (vq.size() > 0) {
        const Json& v = vq.at(0);
        out.push_back("The highest-priority weakness on a reachable system is " + v.str("vuln") + " (" + v.str("name") +
                      ") on " + v.str("device") + ", priority " + fmt(v.num("priority"), 1) + "/100.");
    }
    out.push_back("These are simulated possibilities derived from the modelled topology and published vulnerability "
                  "scores; they are not evidence that an attacker has moved.");
    return out;
}

// ================================================================ traversal
Json Engine::traverse(const std::string& algo, const std::string& source) const {
    int s = require(source);
    Json r;
    r["algorithm"] = algo;
    r["source"] = devices_[s].id;
    Json steps = Json::array();
    if (algo == "bfs") {
        BfsResult b = bfs(graph_, {s});
        for (int v : b.order) {
            Json st;
            st["id"] = devices_[v].id;
            st["from"] = b.parent[v] >= 0 ? Json(devices_[b.parent[v]].id) : Json();
            st["depth"] = b.hops[v];
            steps.push(std::move(st));
        }
        r["edgesExamined"] = b.edgesExamined;
        r["structure"] = "circular queue (FIFO)";
        r["complexity"] = "O(V + E)";
    } else if (algo == "dfs") {
        DfsResult d = dfs(graph_, s);
        std::vector<int> depth(graph_.idBound(), 0);
        for (int v : d.order) {
            if (d.parent[v] >= 0) depth[v] = depth[d.parent[v]] + 1;
            Json st;
            st["id"] = devices_[v].id;
            st["from"] = d.parent[v] >= 0 ? Json(devices_[d.parent[v]].id) : Json();
            st["depth"] = depth[v];
            steps.push(std::move(st));
        }
        Json back = Json::array();
        for (auto& e : d.backEdges) {
            Json p = Json::array();
            p.push(devices_[e.first].id);
            p.push(devices_[e.second].id);
            back.push(std::move(p));
        }
        r["backEdges"] = std::move(back);
        r["edgesExamined"] = d.edgesExamined;
        r["structure"] = "linked stack (LIFO)";
        r["complexity"] = "O(V + E)";
    } else if (algo == "dijkstra") {
        DijkstraResult dj = dijkstra(graph_, {s});
        for (int v : dj.settledOrder) {
            Json st;
            st["id"] = devices_[v].id;
            st["from"] = dj.parent[v] >= 0 ? Json(devices_[dj.parent[v]].id) : Json();
            st["cost"] = dj.dist[v];
            st["probability"] = std::exp(-dj.dist[v]);
            steps.push(std::move(st));
        }
        r["relaxations"] = dj.relaxations;
        r["decreaseKeys"] = dj.decreaseKeys;
        r["structure"] = "indexed binary min-heap";
        r["complexity"] = "O((V + E) log V)";
    } else {
        throw EngineError("algo must be bfs, dfs or dijkstra");
    }
    r["steps"] = std::move(steps);
    return r;
}

// ============================================================ path compare
Json Engine::comparePaths(const std::string& source, const std::string& target) const {
    int s = require(source), t = require(target);
    if (s == t) throw EngineError("source and target must be different devices");
    Json r;
    r["source"] = deviceBrief(s);
    r["target"] = deviceBrief(t);

    BfsResult b = bfs(graph_, {s});
    if (b.hops[t] < 0) {
        r["reachable"] = false;
        r["message"] = devices_[t].id + " is not reachable from " + devices_[s].id + " with the current connections.";
        return r;
    }
    r["reachable"] = true;
    DijkstraResult dj = dijkstra(graph_, {s});
    Json shortest = pathJson(reconstructPath(b.parent, t, true));
    shortest["label"] = "Fewest hops";
    shortest["algorithm"] = "BFS";
    shortest["why"] = "Breadth-first search explores layer by layer, so the first time it reaches the target it has used "
                      "the minimum number of hops. It ignores how hard each hop is.";
    Json probable = pathJson(reconstructPath(dj.parent, t, true));
    probable["label"] = "Most probable";
    probable["algorithm"] = "Dijkstra";
    probable["why"] = "Dijkstra minimises the sum of -ln(p) over the hops, which is the same as maximising the product of "
                      "hop success likelihoods. A longer path can win when each step is easier.";

    PathEnumeration pe = enumeratePaths(graph_, s, t, 8, 4000, 20000);
    // Highest-exposure route: greatest total severity of open vulnerabilities on the devices it touches.
    int bestIdx = -1;
    double bestSev = -1, bestProb = -1;
    struct Alt { int idx; double prob; };
    std::vector<Alt> alts;
    for (std::size_t i = 0; i < pe.paths.size(); ++i) {
        const auto& p = pe.paths[i];
        double sev = 0, cost = 0;
        for (std::size_t k = 1; k < p.size(); ++k) {
            sev += maxOpenCvss(p[k]);
            const Connection* c = connectionBetween(p[k - 1], p[k]);
            if (c) cost += c->cost;
        }
        double prob = std::exp(-cost);
        alts.push_back({static_cast<int>(i), prob});
        if (sev > bestSev + 1e-9 || (std::fabs(sev - bestSev) < 1e-9 && prob > bestProb)) {
            bestSev = sev;
            bestProb = prob;
            bestIdx = static_cast<int>(i);
        }
    }
    Json exposure = bestIdx >= 0 ? pathJson(pe.paths[bestIdx]) : Json();
    if (bestIdx >= 0) {
        exposure["label"] = "Highest exposure";
        exposure["algorithm"] = "DFS enumeration";
        exposure["severityTotal"] = bestSev;
        exposure["why"] = "Depth-first search enumerates every simple path (up to 8 hops). This route touches the most "
                          "severe open vulnerabilities in total, so investigating along it covers the most exploitable "
                          "systems, even if it is neither the shortest nor the most probable.";
    }
    Json routes = Json::array();
    routes.push(std::move(shortest));
    routes.push(std::move(probable));
    if (bestIdx >= 0) routes.push(std::move(exposure));
    r["routes"] = std::move(routes);

    std::sort(alts.begin(), alts.end(), [](const Alt& a, const Alt& c) {
        return a.prob != c.prob ? a.prob > c.prob : a.idx < c.idx;
    });
    Json top = Json::array();
    for (std::size_t i = 0; i < alts.size() && i < 8; ++i) top.push(pathJson(pe.paths[alts[i].idx]));
    r["alternatives"] = std::move(top);
    r["pathsFound"] = pe.totalFound;
    r["truncated"] = pe.truncated;
    r["nodesExpanded"] = pe.nodesExpanded;
    r["explanation"] = "Path length counts hops. Path cost is the sum of -ln(p) for each hop, and lower cost means more "
                       "likely. Risk also weighs what the path touches. The three can disagree, so the shortest path "
                       "is not automatically the most dangerous.";
    return r;
}

// ================================================== reverse reachability
Json Engine::reachers(const std::string& target) const {
    int t = require(target);
    Graph rev;
    graph_.transposeInto(rev);
    BfsResult b = bfs(rev, {t});
    DijkstraResult dj = dijkstra(rev, {t});  // dist in reversed graph = cost from X to target
    Json r;
    r["target"] = deviceBrief(t);
    Json list = Json::array();
    Json entry = Json::array();
    struct Row { int v; double cost; };
    std::vector<Row> rows;
    for (int v : b.order) if (v != t) rows.push_back({v, dj.dist[v]});
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& c) {
        return a.cost != c.cost ? a.cost < c.cost : a.v < c.v;
    });
    std::vector<int> bySeg;
    Json segCount;
    for (const Row& row : rows) {
        Json j = deviceBrief(row.v);
        j["hops"] = b.hops[row.v];
        j["cost"] = row.cost;
        j["probability"] = std::exp(-row.cost);
        j["exposure"] = devices_[row.v].exposure;
        // Path from v to target = reverse of the parent chain in the transposed graph.
        std::vector<int> path;
        for (int x = row.v; x != -1; x = dj.parent[x]) path.push_back(x);
        j["path"] = pathJson(path);
        std::string seg = devices_[row.v].segment;
        segCount[seg] = segCount.integer(seg, 0) + 1;
        if (devices_[row.v].exposure >= 0.9) entry.push(j);
        list.push(std::move(j));
    }
    r["reachers"] = std::move(list);
    r["entryPoints"] = std::move(entry);
    r["bySegment"] = std::move(segCount);
    r["count"] = static_cast<long long>(rows.size());
    r["method"] = "BFS and Dijkstra on the transposed graph (every edge reversed), O(V + E) to build.";
    return r;
}

// ============================================================= blast radius
Json Engine::blastRadius() const {
    std::vector<int> src = compromisedSet();
    Json r;
    r["metrics"] = metricsJson(computeMetrics());
    if (src.empty()) {
        r["layers"] = Json::array();
        r["active"] = false;
        return r;
    }
    r["active"] = true;
    BfsResult b = bfs(graph_, src);
    DijkstraResult dj = dijkstra(graph_, src);
    int maxHop = 0;
    for (int v : b.order) maxHop = std::max(maxHop, b.hops[v]);
    Json layers = Json::array();
    for (int h = 0; h <= maxHop; ++h) {
        Json layer = Json::array();
        for (int v : b.order) {
            if (b.hops[v] != h) continue;
            Json j = deviceBrief(v);
            j["probability"] = std::exp(-dj.dist[v]);
            layer.push(std::move(j));
        }
        layers.push(std::move(layer));
    }
    r["layers"] = std::move(layers);
    Json segs;
    for (int v : b.order) {
        const std::string& sname = devices_[v].segment;
        segs[sname] = segs.integer(sname, 0) + 1;
    }
    r["segments"] = std::move(segs);
    Json crown = Json::array();
    for (int t : crownJewels()) {
        Json j = deviceBrief(t);
        bool reach = b.hops[t] >= 0;
        j["reachable"] = reach;
        j["hops"] = b.hops[t];
        j["cost"] = reach ? Json(dj.dist[t]) : Json();
        j["probability"] = reach ? std::exp(-dj.dist[t]) : 0.0;
        crown.push(std::move(j));
    }
    r["crownJewels"] = std::move(crown);
    return r;
}

// ========================================================= vulnerabilities
Json Engine::vulnerabilities(const Json& args) const {
    std::vector<int> src = compromisedSet();
    DijkstraResult dj = dijkstra(graph_, src);
    double minCvss = args.num("minCvss", 0), maxCvss = args.num("maxCvss", 10);
    Json list = Json::array();
    auto emit = [&](int r) {
        const VulnRecord& rec = vulnRecords_[r];
        if (!rec.alive || !graph_.alive(rec.device)) return;
        const VulnDef& def = catalogue_[rec.def];
        const Device& d = devices_[rec.device];
        double reach = d.status == "compromised" ? 1.0 : (dj.dist[rec.device] < kInf ? std::exp(-dj.dist[rec.device]) : 0.0);
        Json j;
        j["record"] = rec.id;
        j["id"] = def.id;
        j["name"] = def.name;
        j["product"] = def.product;
        j["summary"] = def.summary;
        j["cvss"] = def.cvss;
        j["band"] = severityBand(def.cvss);
        j["kev"] = def.kev;
        j["epss"] = def.epss;
        j["service"] = def.service;
        j["technique"] = def.technique;
        j["synthetic"] = def.synthetic;
        j["patched"] = rec.patched;
        j["device"] = deviceBrief(rec.device);
        j["exposure"] = d.exposure;
        j["reach"] = reach;
        j["reachable"] = dj.dist[rec.device] < kInf;
        j["priority"] = rec.patched ? 0.0 : vulnPriority(def.cvss, d.criticality / 5.0, reach, def.kev, d.exposure);
        Json pf;
        pf["cvss"] = 100 * V_CVSS * def.cvss / 10.0;
        pf["criticality"] = 100 * V_CRITICALITY * d.criticality / 5.0;
        pf["reach"] = 100 * V_REACH * reach;
        pf["kev"] = 100 * V_KEV * (def.kev ? 1 : 0);
        pf["exposure"] = 100 * V_EXPOSURE * d.exposure;
        j["contributions"] = pf;
        list.push(std::move(j));
    };
    // AVL range query: severity index is ordered by CVSS descending, so the
    // range [maxCvss .. minCvss] in key order is "from most to least severe".
    int visited = 0;
    sevTree_->range({static_cast<int>(std::lround(maxCvss * 10)), INT_MIN},
                    {static_cast<int>(std::lround(minCvss * 10)), INT_MAX}, [&](const SevKey& k, int r) {
                        ++visited;
                        (void)k;
                        emit(r);
                    });
    if (args.boolean("includePatched", true))
        for (const VulnRecord& rec : vulnRecords_)
            if (rec.alive && rec.patched) {
                double c = catalogue_[rec.def].cvss;
                if (c >= minCvss && c <= maxCvss) emit(rec.id);
            }
    Json r;
    r["records"] = std::move(list);
    r["index"] = "AVL tree keyed by (CVSS desc, record id); range query visits only matching keys";
    r["indexHeight"] = sevTree_->height();
    r["indexSize"] = static_cast<long long>(sevTree_->size());
    r["rangeVisited"] = visited;
    Json w;
    w["cvss"] = V_CVSS; w["criticality"] = V_CRITICALITY; w["reach"] = V_REACH; w["kev"] = V_KEV; w["exposure"] = V_EXPOSURE;
    r["weights"] = w;
    return r;
}

// ============================================================ choke points
namespace {
struct ReachCount { int reached = 0; int crown = 0; };
// BFS that ignores one vertex and/or one edge — used to measure what a fix would remove.
ReachCount reachWithout(const Graph& g, const std::vector<int>& src, const std::vector<int>& crit,
                        int blockedV, int bu, int bv) {
    ReachCount rc;
    std::vector<char> seen(g.idBound(), 0);
    CircularQueue<int> q(static_cast<std::size_t>(g.idBound() + 1));
    for (int s : src) if (s != blockedV && !seen[s]) { seen[s] = 1; q.enqueue(s); }
    while (!q.empty()) {
        int u = q.dequeue();
        ++rc.reached;
        for (const Edge* e = g.firstEdge(u); e; e = e->next) {
            if (!e->enabled || seen[e->to] || e->to == blockedV) continue;
            if (u == bu && e->to == bv) continue;
            seen[e->to] = 1;
            q.enqueue(e->to);
        }
    }
    for (int c : crit) if (seen[c]) ++rc.crown;
    return rc;
}
} // namespace

Json Engine::chokePoints() {
    std::vector<int> src = compromisedSet();
    Json r;
    if (src.empty()) {
        r["active"] = false;
        r["nodes"] = Json::array();
        r["edges"] = Json::array();
        r["patches"] = Json::array();
        return r;
    }
    std::vector<int> crit;
    std::vector<char> isSource(graph_.idBound(), 0);
    for (int s : src) isSource[s] = 1;
    for (int c : crownJewels()) if (!isSource[c]) crit.push_back(c);
    ReachCount base = reachWithout(graph_, src, crit, -1, -1, -1);
    r["active"] = true;
    r["baseReached"] = base.reached - static_cast<int>(src.size());
    r["baseCrown"] = base.crown;

    // Rank candidates with a min-heap keyed by -(benefit) so extract-min = best fix.
    IndexedMinHeap nodeHeap(graph_.idBound());
    std::vector<ReachCount> nodeRc(graph_.idBound());
    for (int v = 0; v < graph_.idBound(); ++v) {
        if (!graph_.alive(v) || isSource[v] || devices_[v].criticality >= 5) continue;
        ReachCount rc = reachWithout(graph_, src, crit, v, -1, -1);
        nodeRc[v] = rc;
        int crownCut = base.crown - rc.crown;
        int reachCut = base.reached - rc.reached;
        if (crownCut <= 0 && reachCut <= 1) continue;
        nodeHeap.push(v, -(crownCut * 1000.0 + reachCut));
    }
    Json nodes = Json::array();
    while (!nodeHeap.empty() && nodes.size() < 6) {
        int v = nodeHeap.pop();
        Json j = deviceBrief(v);
        j["crownCut"] = base.crown - nodeRc[v].crown;
        j["reachCut"] = base.reached - nodeRc[v].reached - 1;  // excluding the device itself
        j["action"] = "Isolate or segment " + devices_[v].id;
        nodes.push(std::move(j));
    }
    r["nodes"] = std::move(nodes);

    IndexedMinHeap edgeHeap(static_cast<int>(connections_.size()) + 1);
    std::vector<ReachCount> edgeRc(connections_.size());
    for (const Connection& c : connections_) {
        if (!c.alive) continue;
        const Edge* e = graph_.findEdge(c.from, c.to);
        if (!e || !e->enabled) continue;
        ReachCount rc = reachWithout(graph_, src, crit, -1, c.from, c.to);
        edgeRc[c.id] = rc;
        int crownCut = base.crown - rc.crown;
        int reachCut = base.reached - rc.reached;
        if (crownCut <= 0 && reachCut <= 0) continue;
        edgeHeap.push(c.id, -(crownCut * 1000.0 + reachCut));
    }
    Json edges = Json::array();
    while (!edgeHeap.empty() && edges.size() < 6) {
        int cid = edgeHeap.pop();
        Json j = connectionJson(connections_[cid]);
        j["crownCut"] = base.crown - edgeRc[cid].crown;
        j["reachCut"] = base.reached - edgeRc[cid].reached;
        j["action"] = "Block " + connections_[cid].protocol + " from " + devices_[connections_[cid].from].id + " to " +
                      devices_[connections_[cid].to].id;
        edges.push(std::move(j));
    }
    r["edges"] = std::move(edges);

    // Patch impact: temporarily patch each open vulnerability on a reachable device and
    // measure the change in EXPECTED crown-jewel exposure = sum over crown jewels of the
    // most-probable-path likelihood exp(-dist). Dijkstra is re-run for every candidate.
    auto expectedExposure = [&](const DijkstraResult& dr) {
        double s = 0;
        for (int c : crit) if (dr.dist[c] < kInf) s += std::exp(-dr.dist[c]);
        return s;
    };
    DijkstraResult before = dijkstra(graph_, src);
    double baseExp = expectedExposure(before);
    IndexedMinHeap patchHeap(static_cast<int>(vulnRecords_.size()) + 1);
    std::vector<double> afterExp(vulnRecords_.size(), 0);
    for (VulnRecord& rec : vulnRecords_) {
        if (!rec.alive || rec.patched || !graph_.alive(rec.device) || before.dist[rec.device] >= kInf) continue;
        if (catalogue_[rec.def].service == "LOCAL" || isSource[rec.device]) continue;
        rec.patched = true;
        recomputeAllEdges();
        DijkstraResult after = dijkstra(graph_, src);
        rec.patched = false;
        afterExp[rec.id] = expectedExposure(after);
        double gain = baseExp - afterExp[rec.id];
        if (gain > 1e-4) patchHeap.push(rec.id, -gain);
    }
    recomputeAllEdges();
    Json patches = Json::array();
    while (!patchHeap.empty() && patches.size() < 6) {
        int rid = patchHeap.pop();
        const VulnRecord& rec = vulnRecords_[rid];
        Json j;
        j["record"] = rid;
        j["vuln"] = catalogue_[rec.def].id;
        j["name"] = catalogue_[rec.def].name;
        j["device"] = devices_[rec.device].id;
        j["exposureBefore"] = baseExp;
        j["exposureAfter"] = afterExp[rid];
        j["action"] = "Patch " + catalogue_[rec.def].id + " on " + devices_[rec.device].id;
        patches.push(std::move(j));
    }
    r["expectedExposure"] = baseExp;
    r["patches"] = std::move(patches);
    r["method"] = "Each candidate is removed virtually and BFS re-run (O(V+E) each); patch impact re-runs Dijkstra. "
                  "Candidates are ranked with a min-heap keyed by negative benefit. Expected exposure = sum over "
                  "crown jewels of exp(-cheapest path cost).";
    return r;
}

// ============================================================== risk index
Json Engine::riskIndex(const Json& args) const {
    Json r;
    double minS = args.num("minScore", 0), maxS = args.num("maxScore", 100);
    Json list = Json::array();
    riskTree_->range({static_cast<int>(std::lround(maxS * 10)), std::string()},
                     {static_cast<int>(std::lround(minS * 10)), std::string(64, '\x7f')}, [&](const RiskKey& k, int vid) {
                         Json j = deviceBrief(vid);
                         j["score"] = k.scoreX10 / 10.0;
                         list.push(std::move(j));
                     });
    r["devices"] = std::move(list);
    r["height"] = riskTree_->height();
    r["size"] = static_cast<long long>(riskTree_->size());
    r["rotations"] = riskTree_->rotations;
    // Tree structure (for drawing) — the risk index has ~50 nodes.
    std::function<Json(const AvlTree<RiskKey, int, RiskKeyLess>::Node*)> build =
        [&](const AvlTree<RiskKey, int, RiskKeyLess>::Node* n) -> Json {
        if (!n) return Json();
        Json j;
        j["key"] = n->key.id;
        j["score"] = n->key.scoreX10 / 10.0;
        j["height"] = n->height;
        int hl = n->left ? n->left->height : 0, hr = n->right ? n->right->height : 0;
        j["balance"] = hl - hr;
        j["left"] = build(n->left);
        j["right"] = build(n->right);
        return j;
    };
    r["tree"] = build(riskTree_->root());
    return r;
}

Json Engine::explainDevice(const std::string& id) const {
    int v = require(id);
    const Device& d = devices_[v];
    std::vector<int> src = compromisedSet();
    DijkstraResult dj = dijkstra(graph_, src);
    std::vector<int> down = downstreamCounts();
    RiskBreakdown rb = riskOf(v, src.empty() ? nullptr : &dj, down);
    Json r;
    r["device"] = deviceBrief(v);
    r["risk"] = riskJson(rb);
    Json lines = Json::array();
    lines.push(d.id + " (" + d.name + ") scores " + fmt(rb.score, 1) + "/100, so the recommended action is \"" + rb.action + "\".");
    lines.push("Criticality " + std::to_string(d.criticality) + "/5 contributes " + fmt(100 * W_CRITICALITY * rb.criticality, 1) +
               " points. Its role: " + d.role + ".");
    bool kev = false;
    double mc = maxOpenCvss(v, &kev);
    if (mc > 0)
        lines.push("Its most severe open weakness has CVSS " + fmt(mc, 1) + " (" + severityBand(mc) + ")" +
                   (kev ? ", and at least one is on the CISA KEV list" : "") + ".");
    else
        lines.push("It has no open vulnerabilities in the inventory.");
    if (d.status == "compromised") lines.push("It is marked as compromised in this simulation.");
    else if (!src.empty() && dj.dist[v] < kInf) {
        std::vector<int> path = reconstructPath(dj.parent, v, true);
        std::string route;
        for (int x : path) route += (route.empty() ? "" : " -> ") + devices_[x].id;
        lines.push("It is reachable from the compromised set via " + route + " with an estimated likelihood of " +
                   pct(std::exp(-dj.dist[v])) + ".");
    } else if (!src.empty()) {
        lines.push("It is not reachable from the current compromised set.");
    }
    lines.push("From this device an attacker could reach " + std::to_string(down[v]) + " other devices (downstream factor " +
               fmt(rb.downstream, 2) + ").");
    r["explanation"] = std::move(lines);
    return r;
}

// ================================================================== ask
// A deterministic, rule-based analyst assistant. It never invents facts: every
// answer is produced by calling the same engine functions the UI uses.
Json Engine::ask(const std::string& question) const {
    std::string q = lower(question);
    Json r;
    r["question"] = question;
    r["engine"] = "rule-based (deterministic)";
    // Find device mentions by trying every token (and adjacent token pairs) in the hash indexes.
    std::vector<int> mentioned;
    std::string token;
    std::vector<std::string> tokens;
    for (char c : question + " ") {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '.' || c == '_') token += c;
        else if (!token.empty()) { tokens.push_back(token); token.clear(); }
    }
    for (std::string t : tokens) {
        while (!t.empty() && t.back() == '.') t.pop_back();
        int v = resolve(t);
        if (v >= 0 && std::find(mentioned.begin(), mentioned.end(), v) == mentioned.end()) mentioned.push_back(v);
    }
    Json mentionsJ = Json::array();
    for (int v : mentioned) mentionsJ.push(devices_[v].id);
    r["mentions"] = std::move(mentionsJ);
    Json lines = Json::array();
    std::string intent;

    std::vector<int> src = compromisedSet();
    if ((contains(q, "path") || contains(q, "route") || contains(q, "get from") || contains(q, "reach")) &&
        mentioned.size() >= 2) {
        intent = "paths";
        Json cmp = comparePaths(devices_[mentioned[0]].id, devices_[mentioned[1]].id);
        if (!cmp.boolean("reachable")) lines.push(cmp.str("message"));
        else {
            for (const auto& route : cmp.get("routes").items()) {
                std::string path;
                for (const auto& n : route.get("nodes").items()) path += (path.empty() ? "" : " -> ") + n.str("id");
                lines.push(route.str("label") + " (" + route.str("algorithm") + "): " + path + ", " +
                           std::to_string(route.integer("hopCount")) + " hops, likelihood " + pct(route.num("probability")) + ".");
            }
            lines.push(std::to_string(static_cast<long long>(cmp.num("pathsFound"))) + " simple paths exist within 8 hops.");
        }
        r["data"] = cmp;
    } else if ((contains(q, "who can reach") || contains(q, "what can reach") || contains(q, "reach ") ||
                contains(q, "exposed to") || contains(q, "access")) && mentioned.size() == 1) {
        intent = "reachers";
        Json rv = reachers(devices_[mentioned[0]].id);
        lines.push(std::to_string(rv.integer("count")) + " devices could reach " + devices_[mentioned[0]].id + ".");
        int shown = 0;
        for (const auto& e : rv.get("entryPoints").items()) {
            if (shown++ >= 4) break;
            lines.push("Entry point " + e.str("id") + " (" + e.str("name") + "): " + std::to_string(e.integer("hops")) +
                       " hops, likelihood " + pct(e.num("probability")) + ".");
        }
        r["data"] = rv;
    } else if ((contains(q, "why") || contains(q, "risk") || contains(q, "explain") || contains(q, "score")) &&
               mentioned.size() == 1) {
        intent = "explain";
        Json ex = explainDevice(devices_[mentioned[0]].id);
        for (const auto& l : ex.get("explanation").items()) lines.push(l);
        r["data"] = ex;
    } else if (contains(q, "blast") || contains(q, "affected") || contains(q, "impact") || contains(q, "how bad")) {
        intent = "blast";
        Metrics m = computeMetrics();
        if (src.empty()) lines.push("No device is marked as compromised, so there is no blast radius yet.");
        else {
            lines.push("Potential blast radius: " + std::to_string(m.reachable) + " reachable devices, " +
                       std::to_string(m.critical) + " crown jewels exposed, " + std::to_string(m.segments) + " segments.");
            lines.push(std::to_string(m.paths) + " simple attack paths (<= " + std::to_string(kPathHopLimit) +
                       " hops) lead to crown jewels.");
        }
        r["data"] = metricsJson(m);
    } else if (contains(q, "patch") || contains(q, "fix") || contains(q, "first") || contains(q, "recommend") ||
               contains(q, "should")) {
        intent = "recommend";
        if (src.empty()) lines.push("Mark a device as compromised to get recommendations measured against attack paths.");
        else if (lastInvestigation_.has("vulnQueue")) {
            for (const auto& v : lastInvestigation_.get("vulnQueue").items()) {
                lines.push("Patch " + v.str("vuln") + " (" + v.str("name") + ") on " + v.str("device") + ", priority " +
                           fmt(v.num("priority"), 1) + ".");
                if (lines.size() >= 4) break;
            }
        } else {
            lines.push("Run an investigation first; recommendations come from its ranked vulnerability queue.");
        }
    } else if (mentioned.size() == 1) {
        intent = "describe";
        const Device& d = devices_[mentioned[0]];
        lines.push(d.id + " is the " + d.name + " (" + d.type + ") in segment " + d.segment + ", IP " + d.ip + ", OS " + d.os + ".");
        lines.push("Role: " + d.role + ". Owner: " + d.owner + ". Criticality " + std::to_string(d.criticality) + "/5.");
        lines.push("Status: " + d.status + ". Outgoing connections: " + std::to_string(graph_.outDegree(d.vid)) +
                   ", incoming: " + std::to_string(static_cast<int>(incomingConnections(d.vid).size())) + ".");
    } else {
        intent = "help";
        lines.push("I answer from the engine's own graph analysis. Try:");
        lines.push("\"path from WS-FIN-01 to DB-FIN-01\"");
        lines.push("\"who can reach DB-CUST-01\"");
        lines.push("\"why is DC-01 risky\"");
        lines.push("\"what is the blast radius\"");
        lines.push("\"what should I patch first\"");
    }
    r["intent"] = intent;
    r["answer"] = std::move(lines);
    return r;
}

// ================================================================= what-if
Json Engine::setBaseline() {
    baseline_ = computeMetrics();
    hasBaseline_ = true;
    std::vector<int> src = compromisedSet();
    DijkstraResult dj = dijkstra(graph_, src);
    baselineDist_ = Json::object();
    for (int c : crownJewels())
        baselineDist_[devices_[c].id] = (!src.empty() && dj.dist[c] < kInf) ? Json(dj.dist[c]) : Json();
    Json r;
    r["baseline"] = metricsJson(baseline_);
    return r;
}

Json Engine::applyIntervention(const Json& a) {
    std::string type = a.str("type");
    Metrics before = computeMetrics();
    UndoRecord u;
    u.kind = type;
    u.args = a;
    std::string label;

    auto disableConn = [&](Connection& c) {
        if (c.alive && !c.userDisabled) {
            c.userDisabled = true;
            u.touchedConnections.push_back(c.id);
        }
    };

    if (type == "isolate") {
        int v = require(a.str("device"));
        Device& d = devices_[v];
        if (d.status == "isolated") throw EngineError(d.id + " is already isolated");
        u.deviceId = d.id;
        u.previousStatus = d.status;
        d.status = "isolated";
        label = "Isolate " + d.id + " from the network";
    } else if (type == "disableConnection" || type == "enableConnection") {
        int f = require(a.str("from")), t = require(a.str("to"));
        Connection* c = connectionBetween(f, t);
        if (!c) throw EngineError("no connection " + a.str("from") + " -> " + a.str("to"));
        if (type == "disableConnection") {
            if (c->userDisabled) throw EngineError("that connection is already disabled");
            disableConn(*c);
            label = "Disable " + c->protocol + " " + devices_[f].id + " -> " + devices_[t].id;
        } else {
            if (!c->userDisabled) throw EngineError("that connection is already enabled");
            c->userDisabled = false;
            u.touchedConnections.push_back(c->id);
            label = "Re-enable " + c->protocol + " " + devices_[f].id + " -> " + devices_[t].id;
        }
    } else if (type == "patch") {
        std::string vulnId = a.str("vuln");
        int def = vulnDefIndex(vulnId);
        if (def < 0) throw EngineError("unknown vulnerability " + vulnId);
        std::string devKey = a.str("device");
        int only = devKey.empty() ? -1 : require(devKey);
        for (VulnRecord& rec : vulnRecords_) {
            if (!rec.alive || rec.patched || rec.def != def || !graph_.alive(rec.device)) continue;
            if (only >= 0 && rec.device != only) continue;
            rec.patched = true;
            sevTree_->erase({static_cast<int>(std::lround(catalogue_[def].cvss * 10)), rec.id});
            u.touchedVulns.push_back(rec.id);
        }
        if (u.touchedVulns.empty()) throw EngineError("no open instance of " + vulnId + (only >= 0 ? " on " + devices_[only].id : ""));
        label = "Patch " + vulnId + (only >= 0 ? " on " + devices_[only].id
                                               : " fleet-wide (" + std::to_string(u.touchedVulns.size()) + " systems)");
    } else if (type == "blockProtocol") {
        std::string fs = a.str("fromSegment"), ts = a.str("toSegment"), proto = a.str("protocol");
        if (!protocolInfo(proto)) throw EngineError("unknown protocol " + proto);
        for (Connection& c : connections_) {
            if (!c.alive || c.protocol != proto) continue;
            if ((fs.empty() || devices_[c.from].segment == fs) && (ts.empty() || devices_[c.to].segment == ts)) disableConn(c);
        }
        if (u.touchedConnections.empty()) throw EngineError("no active " + proto + " connections match that rule");
        label = "Firewall rule: block " + proto + " from " + (fs.empty() ? std::string("any") : fs) + " to " +
                (ts.empty() ? std::string("any") : ts) + " (" + std::to_string(u.touchedConnections.size()) + " connections)";
    } else if (type == "addFirewall") {
        std::string seg = a.str("segment");
        const Segment* sp = nullptr;
        for (const Segment& s : segments_) if (s.key == seg) sp = &s;
        if (!sp || seg == "INET") throw EngineError("choose an internal segment for the new firewall");
        char id[32];
        std::snprintf(id, sizeof id, "FW-%s-%02d", seg.c_str(), ++firewallCounter_);
        Device d;
        d.id = id;
        d.name = "Segmentation firewall (" + sp->name + ")";
        d.hostname = lower(std::string(id)) + ".corp.northwind.local";
        char ip[32];
        std::snprintf(ip, sizeof ip, "10.0.9.%d", firewallCounter_);
        d.ip = ip;
        d.type = "firewall";
        d.segment = seg;
        d.os = "PAN-OS 11.1";
        d.owner = "Network Ops";
        d.role = "Inspects traffic entering " + sp->name + "; blocks RDP/SMB/WinRM from other segments";
        d.criticality = 3;
        d.exposure = 0.2;
        d.hardened = true;
        d.userAdded = true;
        int vid = putDevice(d);
        devices_[vid].x = sp->x + sp->w - 24;
        devices_[vid].y = sp->y + 24;
        u.addedDevice = vid;
        u.deviceId = d.id;
        for (Connection& c : connections_) {
            if (!c.alive || c.to == vid) continue;
            if (devices_[c.to].segment != seg || devices_[c.from].segment == seg) continue;
            if (c.protocol == "RDP" || c.protocol == "SMB" || c.protocol == "WinRM") disableConn(c);
            else if (!c.inspected) {
                c.inspected = true;
                c.via = d.id;
                u.inspectedConnections.push_back(c.id);
            }
        }
        int jumpHost = resolve("JUMP-01");
        if (jumpHost >= 0 && seg != "MGMT") connect("JUMP-01", d.id, "MGMT");
        label = "Add firewall " + d.id + " in front of " + sp->name;
    } else if (type == "harden") {
        int v = require(a.str("device"));
        if (devices_[v].hardened) throw EngineError(devices_[v].id + " is already hardened");
        u.deviceId = devices_[v].id;
        u.previousHardened = false;
        devices_[v].hardened = true;
        label = "Enforce MFA + EDR on " + devices_[v].id;
    } else if (type == "setCriticality") {
        int v = require(a.str("device"));
        int val = a.integer("value", devices_[v].criticality);
        if (val < 1 || val > 5) throw EngineError("criticality must be between 1 and 5");
        u.deviceId = devices_[v].id;
        u.previousCriticality = devices_[v].criticality;
        devices_[v].criticality = val;
        label = "Set criticality of " + devices_[v].id + " to " + std::to_string(val);
    } else {
        throw EngineError("unknown intervention type '" + type + "'");
    }
    recomputeAllEdges();
    std::vector<AvlRotation> rotations;
    refreshRisk(&rotations);
    Metrics after = computeMetrics();
    u.label = label;
    undo_->push(u);

    Json r;
    r["label"] = label;
    r["before"] = metricsJson(before);
    r["after"] = metricsJson(after);
    r["avlRotations"] = static_cast<long long>(rotations.size());
    r["undoDepth"] = static_cast<long long>(undo_->size());
    Json data;
    data["before"] = metricsJson(before);
    data["after"] = metricsJson(after);
    record("intervention", label,
           "Reachable " + std::to_string(before.reachable) + " -> " + std::to_string(after.reachable) +
               ", crown jewels exposed " + std::to_string(before.critical) + " -> " + std::to_string(after.critical) +
               ", paths " + std::to_string(before.paths) + " -> " + std::to_string(after.paths) + ".",
           data);
    return r;
}

Json Engine::undoIntervention() {
    if (undo_->empty()) throw EngineError("there is no intervention to undo");
    UndoRecord u = undo_->pop();
    Metrics before = computeMetrics();
    for (int cid : u.touchedConnections) {
        Connection& c = connections_[cid];
        c.userDisabled = (u.kind == "enableConnection");  // invert what we did
    }
    for (int rid : u.touchedVulns) {
        VulnRecord& rec = vulnRecords_[rid];
        rec.patched = false;
        if (rec.alive) sevTree_->insert({static_cast<int>(std::lround(catalogue_[rec.def].cvss * 10)), rec.id}, rec.id);
    }
    for (int cid : u.inspectedConnections) {
        connections_[cid].inspected = false;
        const Device& a = devices_[connections_[cid].from];
        const Device& b = devices_[connections_[cid].to];
        connections_[cid].via = a.segment == b.segment ? "" : (a.segment == "INET" || b.segment == "INET" ? "FW-EDGE-01" : (a.segment == "CLOUD" || b.segment == "CLOUD" ? "Site-to-site VPN" : "FW-INT-01"));
    }
    if (u.kind == "isolate") devices_[resolve(u.deviceId)].status = u.previousStatus;
    if (u.kind == "harden") devices_[resolve(u.deviceId)].hardened = u.previousHardened;
    if (u.kind == "setCriticality") devices_[resolve(u.deviceId)].criticality = u.previousCriticality;
    if (u.kind == "addFirewall" && u.addedDevice >= 0 && graph_.alive(u.addedDevice)) {
        removeDevice(devices_[u.addedDevice].id);
        --firewallCounter_;
    }
    recomputeAllEdges();
    refreshRisk(nullptr);
    Metrics after = computeMetrics();
    record("intervention", "Undo: " + u.label,
           "Reachable " + std::to_string(before.reachable) + " -> " + std::to_string(after.reachable) + ".");
    Json r;
    r["undone"] = u.label;
    r["after"] = metricsJson(after);
    r["undoDepth"] = static_cast<long long>(undo_->size());
    return r;
}

Json Engine::simulatorState() const {
    Json r;
    Metrics now = computeMetrics();
    r["current"] = metricsJson(now);
    r["baseline"] = hasBaseline_ ? metricsJson(baseline_) : Json();
    std::vector<int> src = compromisedSet();
    DijkstraResult dj = dijkstra(graph_, src);
    Json crown = Json::array();
    for (int c : crownJewels()) {
        Json j = deviceBrief(c);
        j["costNow"] = (!src.empty() && dj.dist[c] < kInf) ? Json(dj.dist[c]) : Json();
        j["probabilityNow"] = (!src.empty() && dj.dist[c] < kInf) ? std::exp(-dj.dist[c]) : 0.0;
        const Json& b = baselineDist_.get(devices_[c].id);
        j["costBaseline"] = b;
        j["probabilityBaseline"] = b.isNumber() ? std::exp(-b.asNumber()) : 0.0;
        crown.push(std::move(j));
    }
    r["crownJewels"] = std::move(crown);
    Json stack = Json::array();
    undo_->forEach([&](const UndoRecord& u) {
        Json j;
        j["kind"] = u.kind;
        j["label"] = u.label;
        stack.push(std::move(j));
    });
    r["interventions"] = std::move(stack);  // top of stack first
    Json comp = Json::array();
    for (int s : src) comp.push(devices_[s].id);
    r["compromised"] = std::move(comp);
    return r;
}

// ================================================================== report
Json Engine::report() {
    Json r;
    r["title"] = "Sentinel investigation report";
    r["organisation"] = "Northwind Logistics (synthetic)";
    r["scenario"] = scenario_;
    r["disclaimer"] = "This report describes SIMULATED attack paths on a synthetic network model. Reachable systems "
                      "indicate potential attacker movement under the modelled assumptions, not observed compromise.";
    std::vector<int> src = compromisedSet();
    Json comp = Json::array();
    for (int s : src) comp.push(deviceBrief(s));
    r["compromised"] = std::move(comp);
    Metrics m = computeMetrics();
    r["metrics"] = metricsJson(m);
    r["baseline"] = hasBaseline_ ? metricsJson(baseline_) : Json();
    r["investigated"] = investigated_;
    if (investigated_) {
        r["narrative"] = lastInvestigation_.get("narrative");
        r["paths"] = lastInvestigation_.get("paths");
        r["queue"] = lastInvestigation_.get("queue");
        r["vulnQueue"] = lastInvestigation_.get("vulnQueue");
        r["classification"] = lastInvestigation_.get("classification");
    }
    Json choke = chokePoints();
    r["chokePoints"] = choke;
    Json recs = Json::array();
    int n = 0;
    for (const auto& p : choke.get("patches").items()) {
        if (n++ >= 3) break;
        Json j;
        j["action"] = p.str("action");
        j["effect"] = "Expected crown-jewel exposure falls from " + fmt(p.num("exposureBefore")) + " to " +
                      fmt(p.num("exposureAfter")) + " (sum of most-probable-path likelihoods).";
        j["kind"] = "patch";
        recs.push(std::move(j));
    }
    n = 0;
    for (const auto& e : choke.get("edges").items()) {
        if (n++ >= 2) break;
        Json j;
        j["action"] = e.str("action");
        j["effect"] = "Removes " + std::to_string(e.integer("crownCut")) + " crown jewels and " +
                      std::to_string(e.integer("reachCut")) + " devices from the reachable set.";
        j["kind"] = "segment";
        recs.push(std::move(j));
    }
    n = 0;
    for (const auto& v : choke.get("nodes").items()) {
        if (n++ >= 2) break;
        Json j;
        j["action"] = v.str("action");
        j["effect"] = "Removes " + std::to_string(v.integer("crownCut")) + " crown jewels and " +
                      std::to_string(v.integer("reachCut")) + " other devices from the reachable set.";
        j["kind"] = "isolate";
        recs.push(std::move(j));
    }
    for (int s : src) {
        if (devices_[s].type == "internet") continue;
        Json j;
        j["action"] = "Contain " + devices_[s].id + ": isolate it, reset credentials used on it and collect forensic evidence";
        j["effect"] = "Standard containment for a suspected compromised host.";
        j["kind"] = "contain";
        recs.push(std::move(j));
    }
    r["recommendations"] = std::move(recs);
    Json stack = Json::array();
    undo_->forEach([&](const UndoRecord& u) { stack.push(u.label); });
    r["interventions"] = std::move(stack);
    r["timeline"] = events().get("events");
    record("report", "Report generated", std::to_string(r.get("recommendations").size()) + " recommendations.");
    return r;
}

// ================================================================ overview
Json Engine::overview() const {
    Json r;
    r["scenario"] = scenario_;
    r["devices"] = graph_.vertexCount();
    r["connections"] = graph_.edgeCount();
    r["segments"] = static_cast<long long>(segments_.size());
    int crown = 0, internetFacing = 0;
    Json byType, bySegment;
    for (const Device& d : devices_) {
        if (!d.alive) continue;
        if (d.criticality >= 5) ++crown;
        if (d.exposure >= 0.9 && d.type != "internet") ++internetFacing;
        byType[d.type] = byType.integer(d.type, 0) + 1;
    }
    r["crownJewels"] = crown;
    r["internetFacing"] = internetFacing;
    r["byType"] = std::move(byType);
    int open = 0, critical = 0, high = 0, medium = 0, low = 0, kev = 0, patched = 0;
    for (const VulnRecord& rec : vulnRecords_) {
        if (!rec.alive || !graph_.alive(rec.device)) continue;
        if (rec.patched) { ++patched; continue; }
        ++open;
        const VulnDef& d = catalogue_[rec.def];
        if (d.kev) ++kev;
        if (d.cvss >= 9) ++critical; else if (d.cvss >= 7) ++high; else if (d.cvss >= 4) ++medium; else ++low;
    }
    Json vul;
    vul["open"] = open;
    vul["critical"] = critical;
    vul["high"] = high;
    vul["medium"] = medium;
    vul["low"] = low;
    vul["kev"] = kev;
    vul["patched"] = patched;
    std::vector<int> src = compromisedSet();
    Metrics m = computeMetrics();
    vul["requiringInvestigation"] = m.vulnerable;
    r["vulnerabilities"] = std::move(vul);
    Json comp = Json::array();
    for (int s : src) comp.push(deviceBrief(s));
    r["compromised"] = std::move(comp);
    r["metrics"] = metricsJson(m);
    // External exposure: probability-weighted criticality reachable from the internet.
    double extIndex = 0;
    int inet = resolve("INTERNET");
    if (inet >= 0) {
        DijkstraResult dj = dijkstra(graph_, {inet});
        double w = 0, t = 0;
        for (const Device& d : devices_) {
            if (!d.alive || d.vid == inet) continue;
            t += d.criticality;
            if (dj.dist[d.vid] < kInf) w += d.criticality * std::exp(-dj.dist[d.vid]);
        }
        extIndex = t > 0 ? std::round(1000.0 * w / t) / 10.0 : 0;
    }
    r["externalExposure"] = extIndex;
    double health = 100.0 - (0.5 * extIndex + 0.5 * m.exposureScore);
    r["health"] = std::round(health * 10) / 10;
    r["healthFormula"] = "100 - (0.5 x external exposure index + 0.5 x compromise exposure index)";
    // Segments summary with average risk
    Json segs = Json::array();
    BfsResult b = bfs(graph_, src);
    for (const Segment& s : segments_) {
        Json j;
        j["key"] = s.key;
        j["name"] = s.name;
        int cnt = 0, reach = 0;
        double sum = 0;
        for (const Device& d : devices_) {
            if (!d.alive || d.segment != s.key) continue;
            ++cnt;
            if (riskKeyOf_[d.vid] != INT_MIN) sum += riskKeyOf_[d.vid] / 10.0;
            if (!src.empty() && b.hops[d.vid] >= 0) ++reach;
        }
        j["devices"] = cnt;
        j["reachable"] = reach;
        j["avgRisk"] = cnt ? std::round(10 * sum / cnt) / 10 : 0.0;
        segs.push(std::move(j));
    }
    r["segmentSummary"] = std::move(segs);
    Json top = Json::array();
    int act = 0, attend = 0, track = 0;
    riskTree_->inorder([&](const RiskKey& k, int vid) {
        double s = k.scoreX10 / 10.0;
        if (s >= 65) ++act; else if (s >= 40) ++attend; else ++track;
        if (top.size() < 8) {
            Json j = deviceBrief(vid);
            j["score"] = s;
            top.push(std::move(j));
        }
    });
    r["topRisks"] = std::move(top);
    Json dist;
    dist["Act"] = act;
    dist["Attend"] = attend;
    dist["Track"] = track;
    r["riskDistribution"] = std::move(dist);
    r["investigationActive"] = investigated_;
    r["interventions"] = static_cast<long long>(undo_->size());
    Json recent = Json::array();
    std::vector<const TimelineEvent*> evs;
    for (auto* n = timeline_->tail(); n && evs.size() < 6; n = n->prev) evs.push_back(&n->value);
    for (const auto* e : evs) {
        Json j;
        j["seq"] = e->seq;
        j["kind"] = e->kind;
        j["title"] = e->title;
        j["t"] = e->tMs;
        recent.push(std::move(j));
    }
    r["recentEvents"] = std::move(recent);
    r["eventCount"] = static_cast<long long>(timeline_->size());
    return r;
}

} // namespace sentinel
