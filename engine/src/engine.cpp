// engine.cpp — state management, indexes, topology editing, scoring and the
// command dispatcher.
#include "sentinel/engine.hpp"

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdio>
#include <set>

namespace sentinel {

static std::string fmt(double v, int decimals = 2) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.*f", decimals, v);
    return buf;
}

Engine::Engine() {
    started_ = std::chrono::steady_clock::now();
    loadScenario("A");
}

void Engine::resetState() {
    graph_.clear();
    devices_.clear();
    connections_.clear();
    catalogue_.clear();
    vulnRecords_.clear();
    segments_.clear();
    searchEntries_.clear();
    riskKeyOf_.clear();
    idIndex_.reset(new ChainedHashTable(16));
    hostIndex_.reset(new ChainedHashTable(16));
    ipIndex_.reset(new OpenAddressingHashTable(16));
    vulnIdIndex_.reset(new ChainedHashTable(16));
    trie_.reset(new Trie());
    riskTree_.reset(new AvlTree<RiskKey, int, RiskKeyLess>());
    riskTree_->keyToString = [](const RiskKey& k) { return k.id + " (" + fmt(k.scoreX10 / 10.0, 1) + ")"; };
    sevTree_.reset(new AvlTree<SevKey, int, SevKeyLess>());
    undo_.reset(new LinkedStack<UndoRecord>());
    timeline_.reset(new DoublyLinkedList<TimelineEvent>());
    eventSeq_ = 0;
    started_ = std::chrono::steady_clock::now();
    hasBaseline_ = false;
    investigated_ = false;
    lastInvestigation_ = Json();
    firewallCounter_ = 0;
}

// =============================================================== indexing
int Engine::addSearchEntry(const std::string& kind, const std::string& label, int device, int vuln) {
    SearchEntry e{kind, label, device, vuln, true};
    searchEntries_.push_back(e);
    int id = static_cast<int>(searchEntries_.size()) - 1;
    trie_->insert(label, id);
    return id;
}

void Engine::indexDevice(const Device& d) {
    idIndex_->insert(d.id, d.vid);
    if (!d.hostname.empty()) hostIndex_->insert(d.hostname, d.vid);
    if (!d.ip.empty()) ipIndex_->insert(d.ip, d.vid);
    addSearchEntry("device", d.id, d.vid, -1);
    if (!d.hostname.empty()) addSearchEntry("hostname", d.hostname, d.vid, -1);
    if (!d.ip.empty()) addSearchEntry("ip", d.ip, d.vid, -1);
    if (!d.name.empty()) addSearchEntry("name", d.name, d.vid, -1);
}

void Engine::unindexDevice(const Device& d) {
    idIndex_->erase(d.id);
    hostIndex_->erase(d.hostname);
    ipIndex_->erase(d.ip);
    for (std::size_t i = 0; i < searchEntries_.size(); ++i) {
        SearchEntry& e = searchEntries_[i];
        if (e.alive && e.device == d.vid) {
            trie_->erase(e.label, static_cast<int>(i));
            e.alive = false;
        }
    }
}

int Engine::resolve(const std::string& key) const {
    int v = -1;
    if (idIndex_->find(key, v) && graph_.alive(v)) return v;
    if (ipIndex_->find(key, v) && graph_.alive(v)) return v;
    if (hostIndex_->find(key, v) && graph_.alive(v)) return v;
    // case-insensitive fallback on the id
    std::string up;
    for (char c : key) up += static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
    if (up != key && idIndex_->find(up, v) && graph_.alive(v)) return v;
    return -1;
}

int Engine::require(const std::string& key) const {
    if (key.empty()) throw EngineError("a device id, hostname or IP address is required");
    int v = resolve(key);
    if (v < 0) throw EngineError("no device matches '" + key + "'");
    return v;
}

// ========================================================== edge weights
// p(u -> v) = baseP(protocol)
//   raised by the best open vulnerability on v reachable over that protocol:
//       p' = 1 - (1 - p)(1 - 0.9 * cvss/10)
//   halved if v is hardened (MFA / EDR), and by 0.6 if an inspection firewall sits in the path.
// cost = -ln(p'), so cheapest path == most probable path.
void Engine::recomputeEdge(Connection& c) {
    double p = c.baseP;
    c.enablingVulns.clear();
    if (c.to >= 0 && c.to < static_cast<int>(devices_.size())) {
        const Device& target = devices_[c.to];
        double best = 0;
        int bestRec = -1;
        for (int r : target.vulns) {
            const VulnRecord& rec = vulnRecords_[r];
            if (!rec.alive || rec.patched) continue;
            const VulnDef& def = catalogue_[rec.def];
            if (def.service == c.protocol) {
                if (def.cvss > best) { best = def.cvss; bestRec = r; }
            }
        }
        if (bestRec >= 0) {
            p = 1.0 - (1.0 - p) * (1.0 - 0.9 * best / 10.0);
            c.enablingVulns.push_back(bestRec);
        }
        if (target.hardened) p *= 0.5;
    }
    if (c.inspected) p *= 0.6;
    c.p = clampP(p);
    c.cost = costOf(c.p);
}

void Engine::syncEdgeToGraph(const Connection& c) {
    Edge* e = graph_.findEdge(c.from, c.to);
    if (!e) return;
    e->cost = c.cost;
    const Device& a = devices_[c.from];
    const Device& b = devices_[c.to];
    e->enabled = c.alive && !c.userDisabled && a.status != "isolated" && b.status != "isolated";
}

void Engine::recomputeAllEdges() {
    for (Connection& c : connections_) {
        if (!c.alive) continue;
        recomputeEdge(c);
        syncEdgeToGraph(c);
    }
}

Connection* Engine::connectionBetween(int u, int v) {
    Edge* e = graph_.findEdge(u, v);
    return e ? &connections_[e->tag] : nullptr;
}
const Connection* Engine::connectionBetween(int u, int v) const {
    const Edge* e = graph_.findEdge(u, v);
    return e ? &connections_[e->tag] : nullptr;
}

std::vector<int> Engine::outgoingConnections(int vid) const {
    std::vector<int> out;
    for (const Edge* e = graph_.firstEdge(vid); e; e = e->next) out.push_back(e->tag);
    return out;
}
std::vector<int> Engine::incomingConnections(int vid) const {
    std::vector<int> out;
    for (const Connection& c : connections_)
        if (c.alive && c.to == vid) out.push_back(c.id);
    return out;
}

// ================================================================ scoring
std::vector<int> Engine::compromisedSet() const {
    std::vector<int> s;
    for (const Device& d : devices_)
        if (d.alive && d.status == "compromised") s.push_back(d.vid);
    return s;
}

std::vector<int> Engine::crownJewels() const {
    std::vector<int> s;
    for (const Device& d : devices_)
        if (d.alive && d.criticality >= 5) s.push_back(d.vid);
    return s;
}

double Engine::maxOpenCvss(int vid, bool* kev) const {
    double best = 0;
    if (kev) *kev = false;
    for (int r : devices_[vid].vulns) {
        const VulnRecord& rec = vulnRecords_[r];
        if (!rec.alive || rec.patched) continue;
        const VulnDef& d = catalogue_[rec.def];
        best = std::max(best, d.cvss);
        if (kev && d.kev) *kev = true;
    }
    return best;
}

// For every device: how many other devices it can reach (one BFS each).
// O(V * (V + E)) — about 50 * 200 operations here, recomputed on change.
std::vector<int> Engine::downstreamCounts() const {
    std::vector<int> out(graph_.idBound(), 0);
    for (int v = 0; v < graph_.idBound(); ++v) {
        if (!graph_.alive(v)) continue;
        BfsResult r = bfs(graph_, {v});
        out[v] = static_cast<int>(r.order.size()) - 1;
    }
    return out;
}

RiskBreakdown Engine::riskOf(int vid, const DijkstraResult* dj, const std::vector<int>& downstream) const {
    const Device& d = devices_[vid];
    RiskBreakdown r;
    bool kev = false;
    r.severity = maxOpenCvss(vid, &kev) / 10.0;
    r.kev = kev ? 1.0 : 0.0;
    r.criticality = d.criticality / 5.0;
    r.exposure = d.exposure;
    int n = graph_.vertexCount();
    r.downstream = n > 1 ? static_cast<double>(downstream[vid]) / (n - 1) : 0;
    if (d.status == "compromised") r.reach = 1.0;
    else if (dj && dj->dist[vid] < kInf) r.reach = std::exp(-dj->dist[vid]);
    else r.reach = 0;
    finishRisk(r);
    return r;
}

Json Engine::riskJson(const RiskBreakdown& r) const {
    Json j;
    j["score"] = r.score;
    j["action"] = r.action;
    Json f;
    f["severity"] = r.severity;
    f["criticality"] = r.criticality;
    f["reach"] = r.reach;
    f["kev"] = r.kev;
    f["exposure"] = r.exposure;
    f["downstream"] = r.downstream;
    j["factors"] = f;
    Json w;
    w["severity"] = W_SEVERITY;
    w["criticality"] = W_CRITICALITY;
    w["reach"] = W_REACH;
    w["kev"] = W_KEV;
    w["exposure"] = W_EXPOSURE;
    w["downstream"] = W_DOWNSTREAM;
    j["weights"] = w;
    Json c;
    c["severity"] = 100 * W_SEVERITY * r.severity;
    c["criticality"] = 100 * W_CRITICALITY * r.criticality;
    c["reach"] = 100 * W_REACH * r.reach;
    c["kev"] = 100 * W_KEV * r.kev;
    c["exposure"] = 100 * W_EXPOSURE * r.exposure;
    c["downstream"] = 100 * W_DOWNSTREAM * r.downstream;
    j["contributions"] = c;
    return j;
}

// Recompute every device's risk and update the AVL risk index: erase the old
// key, insert the new one. Rotations performed are reported to the caller.
void Engine::refreshRisk(std::vector<AvlRotation>* rotations) {
    std::vector<int> sources = compromisedSet();
    DijkstraResult dj = dijkstra(graph_, sources);
    std::vector<int> down = downstreamCounts();
    riskTree_->rotationLog = rotations;
    riskKeyOf_.resize(devices_.size(), INT_MIN);
    for (const Device& d : devices_) {
        if (!d.alive) continue;
        RiskBreakdown r = riskOf(d.vid, sources.empty() ? nullptr : &dj, down);
        int key = static_cast<int>(std::lround(r.score * 10));
        if (riskKeyOf_[d.vid] == key) continue;
        if (riskKeyOf_[d.vid] != INT_MIN) riskTree_->erase({riskKeyOf_[d.vid], d.id});
        riskTree_->insert({key, d.id}, d.vid);
        riskKeyOf_[d.vid] = key;
    }
    riskTree_->rotationLog = nullptr;
}

// =============================================================== timeline
void Engine::record(const std::string& kind, const std::string& title, const std::string& detail, Json data) {
    TimelineEvent ev;
    ev.seq = ++eventSeq_;
    ev.tMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started_).count();
    ev.kind = kind;
    ev.title = title;
    ev.detail = detail;
    ev.data = std::move(data);
    timeline_->pushBack(std::move(ev));
    if (timeline_->size() > 500) timeline_->popFront();  // bounded history
}

Json Engine::events() const {
    Json list = Json::array();
    for (auto* n = timeline_->head(); n; n = n->next) {
        const TimelineEvent& e = n->value;
        Json j;
        j["seq"] = e.seq;
        j["t"] = e.tMs;
        j["kind"] = e.kind;
        j["title"] = e.title;
        j["detail"] = e.detail;
        j["data"] = e.data;
        list.push(std::move(j));
    }
    Json r;
    r["events"] = std::move(list);
    r["structure"] = "doubly linked list";
    r["size"] = static_cast<long long>(timeline_->size());
    return r;
}

// =============================================================== topology
Json Engine::deviceBrief(int vid) const {
    const Device& d = devices_[vid];
    Json j;
    j["id"] = d.id;
    j["name"] = d.name;
    j["type"] = d.type;
    j["segment"] = d.segment;
    j["ip"] = d.ip;
    j["criticality"] = d.criticality;
    j["status"] = d.status;
    return j;
}

Json Engine::connectionJson(const Connection& c) const {
    Json j;
    j["id"] = c.id;
    j["from"] = devices_[c.from].id;
    j["to"] = devices_[c.to].id;
    j["protocol"] = c.protocol;
    j["technique"] = c.technique;
    j["via"] = c.via;
    j["baseP"] = c.baseP;
    j["p"] = c.p;
    j["cost"] = c.cost;
    const Edge* e = graph_.findEdge(c.from, c.to);
    j["enabled"] = e ? e->enabled : false;
    j["userDisabled"] = c.userDisabled;
    j["inspected"] = c.inspected;
    Json ev = Json::array();
    for (int r : c.enablingVulns) ev.push(catalogue_[vulnRecords_[r].def].id);
    j["enablingVulns"] = std::move(ev);
    return j;
}

Json Engine::topology() const {
    Json r;
    Json segs = Json::array();
    for (const Segment& s : segments_) {
        Json j;
        j["key"] = s.key;
        j["name"] = s.name;
        j["description"] = s.description;
        j["x"] = s.x; j["y"] = s.y; j["w"] = s.w; j["h"] = s.h;
        j["trust"] = s.trust;
        segs.push(std::move(j));
    }
    r["segments"] = std::move(segs);
    Json devs = Json::array();
    for (const Device& d : devices_) {
        if (!d.alive) continue;
        Json j = deviceBrief(d.vid);
        j["hostname"] = d.hostname;
        j["os"] = d.os;
        j["owner"] = d.owner;
        j["role"] = d.role;
        j["exposure"] = d.exposure;
        j["hardened"] = d.hardened;
        j["x"] = d.x;
        j["y"] = d.y;
        bool kev = false;
        j["maxCvss"] = maxOpenCvss(d.vid, &kev);
        j["kev"] = kev;
        int open = 0;
        for (int v : d.vulns) if (vulnRecords_[v].alive && !vulnRecords_[v].patched) ++open;
        j["openVulns"] = open;
        j["risk"] = riskKeyOf_.size() > static_cast<std::size_t>(d.vid) && riskKeyOf_[d.vid] != INT_MIN
                        ? riskKeyOf_[d.vid] / 10.0 : 0.0;
        j["userAdded"] = d.userAdded;
        devs.push(std::move(j));
    }
    r["devices"] = std::move(devs);
    Json edges = Json::array();
    for (const Connection& c : connections_)
        if (c.alive) edges.push(connectionJson(c));
    r["connections"] = std::move(edges);
    Json protos = Json::array();
    for (const auto& p : protocolTable()) {
        Json j;
        j["protocol"] = p.protocol;
        j["baseP"] = p.baseP;
        j["technique"] = p.technique;
        j["meaning"] = p.meaning;
        protos.push(std::move(j));
    }
    r["protocols"] = std::move(protos);
    r["scenario"] = scenario_;
    r["vertexCount"] = graph_.vertexCount();
    r["edgeCount"] = graph_.edgeCount();
    return r;
}

Json Engine::device(const std::string& key) const {
    int vid = require(key);
    const Device& d = devices_[vid];
    Json j = deviceBrief(vid);
    j["hostname"] = d.hostname;
    j["os"] = d.os;
    j["owner"] = d.owner;
    j["role"] = d.role;
    j["exposure"] = d.exposure;
    j["hardened"] = d.hardened;
    Json vulns = Json::array();
    for (int r : d.vulns) {
        const VulnRecord& rec = vulnRecords_[r];
        if (!rec.alive) continue;
        const VulnDef& def = catalogue_[rec.def];
        Json v;
        v["record"] = rec.id;
        v["id"] = def.id;
        v["name"] = def.name;
        v["cvss"] = def.cvss;
        v["band"] = severityBand(def.cvss);
        v["kev"] = def.kev;
        v["service"] = def.service;
        v["technique"] = def.technique;
        v["summary"] = def.summary;
        v["synthetic"] = def.synthetic;
        v["patched"] = rec.patched;
        vulns.push(std::move(v));
    }
    j["vulnerabilities"] = std::move(vulns);
    Json out = Json::array(), in = Json::array();
    for (int c : outgoingConnections(vid)) out.push(connectionJson(connections_[c]));
    for (int c : incomingConnections(vid)) in.push(connectionJson(connections_[c]));
    j["outgoing"] = std::move(out);
    j["incoming"] = std::move(in);
    // Risk breakdown in the current investigation context
    std::vector<int> src = compromisedSet();
    DijkstraResult dj = dijkstra(graph_, src);
    RiskBreakdown rb = riskOf(vid, src.empty() ? nullptr : &dj, downstreamCounts());
    j["risk"] = riskJson(rb);
    // How the hash index found it
    ProbeTrace t = idIndex_->trace(d.id);
    Json h;
    h["table"] = "separate chaining";
    h["bucket"] = static_cast<long long>(t.homeBucket);
    h["chainPosition"] = static_cast<long long>(t.visited.empty() ? 0 : t.visited.back());
    h["capacity"] = static_cast<long long>(idIndex_->capacity());
    j["hashLookup"] = h;
    return j;
}

Json Engine::lookup(const std::string& key) const {
    Json r;
    r["key"] = key;
    ProbeTrace byId = idIndex_->trace(key);
    ProbeTrace byIp = ipIndex_->trace(key);
    ProbeTrace byHost = hostIndex_->trace(key);
    auto traceJson = [](const ProbeTrace& t, const char* table, std::size_t cap, double load) {
        Json j;
        j["table"] = table;
        j["found"] = t.found;
        j["bucket"] = static_cast<long long>(t.homeBucket);
        Json v = Json::array();
        for (auto x : t.visited) v.push(static_cast<long long>(x));
        j["probes"] = std::move(v);
        j["capacity"] = static_cast<long long>(cap);
        j["loadFactor"] = load;
        return j;
    };
    Json traces = Json::array();
    traces.push(traceJson(byId, "device-id index (separate chaining)", idIndex_->capacity(), idIndex_->loadFactor()));
    traces.push(traceJson(byIp, "IP index (open addressing, linear probing)", ipIndex_->capacity(), ipIndex_->loadFactor()));
    traces.push(traceJson(byHost, "hostname index (separate chaining)", hostIndex_->capacity(), hostIndex_->loadFactor()));
    r["traces"] = std::move(traces);
    int vid = byId.found ? byId.value : (byIp.found ? byIp.value : (byHost.found ? byHost.value : -1));
    r["found"] = vid >= 0 && graph_.alive(vid);
    if (vid >= 0 && graph_.alive(vid)) r["device"] = deviceBrief(vid);
    return r;
}

Json Engine::search(const std::string& prefix, int limit) const {
    Json r;
    int visited = 0;
    auto matches = trie_->autocomplete(prefix, static_cast<std::size_t>(limit > 0 ? limit * 3 : 30), &visited);
    Json list = Json::array();
    std::set<std::string> seen;
    for (const auto& m : matches) {
        const SearchEntry& e = searchEntries_[m.payload];
        if (!e.alive) continue;
        std::string dedupe = e.kind + "|" + e.label;
        if (seen.count(dedupe)) continue;
        seen.insert(dedupe);
        Json j;
        j["kind"] = e.kind;
        j["label"] = e.label;
        if (e.device >= 0) {
            j["device"] = devices_[e.device].id;
            j["deviceName"] = devices_[e.device].name;
        }
        if (e.vuln >= 0) {
            j["vuln"] = catalogue_[e.vuln].id;
            j["vulnName"] = catalogue_[e.vuln].name;
            int affected = 0;
            for (const VulnRecord& rec : vulnRecords_)
                if (rec.alive && !rec.patched && rec.def == e.vuln && devices_[rec.device].alive) ++affected;
            j["affected"] = affected;
        }
        list.push(std::move(j));
        if (static_cast<int>(list.size()) >= limit) break;
    }
    r["prefix"] = prefix;
    r["results"] = std::move(list);
    r["nodesVisited"] = visited;
    r["totalWithPrefix"] = trie_->countWithPrefix(prefix);
    r["matchedLength"] = trie_->matchedPrefixLength(prefix);
    r["trieNodes"] = static_cast<long long>(trie_->nodes());
    r["trieWords"] = static_cast<long long>(trie_->words());
    return r;
}

Json Engine::addDevice(const Json& spec) {
    Device d;
    d.id = spec.str("id");
    if (d.id.empty()) throw EngineError("device id is required");
    for (char c : d.id)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_'))
            throw EngineError("device id may only contain letters, digits, '-' and '_'");
    d.name = spec.str("name", d.id);
    d.hostname = spec.str("hostname");
    d.ip = spec.str("ip");
    d.type = spec.str("type", "server");
    d.segment = spec.str("segment", "SRV");
    bool segOk = false;
    for (const Segment& s : segments_) segOk = segOk || s.key == d.segment;
    if (!segOk) throw EngineError("unknown segment " + d.segment);
    d.os = spec.str("os", "Unknown");
    d.owner = spec.str("owner", "Unassigned");
    d.role = spec.str("role", "Added during investigation");
    d.criticality = std::max(1, std::min(5, spec.integer("criticality", 2)));
    d.exposure = std::max(0.0, std::min(1.0, spec.num("exposure", 0.3)));
    d.userAdded = true;
    int vid = putDevice(d);
    // place near the centre of its segment, offset so new devices do not stack
    for (const Segment& s : segments_)
        if (s.key == d.segment) {
            devices_[vid].x = s.x + s.w / 2 + (vid % 5) * 14 - 28;
            devices_[vid].y = s.y + s.h - 40 - (vid % 3) * 14;
        }
    refreshRisk(nullptr);
    record("change", "Device added: " + d.id, d.name + " in segment " + d.segment);
    return deviceBrief(vid);
}

Json Engine::removeDevice(const std::string& id) {
    int vid = require(id);
    Device& d = devices_[vid];
    // Detach from indexes first (they reference the vertex id).
    unindexDevice(d);
    if (riskKeyOf_[vid] != INT_MIN) riskTree_->erase({riskKeyOf_[vid], d.id});
    riskKeyOf_[vid] = INT_MIN;
    for (int r : d.vulns) {
        VulnRecord& rec = vulnRecords_[r];
        if (!rec.patched) sevTree_->erase({static_cast<int>(std::lround(catalogue_[rec.def].cvss * 10)), rec.id});
        rec.alive = false;
    }
    for (Connection& c : connections_)
        if (c.from == vid || c.to == vid) c.alive = false;
    int before = graph_.edgeCount();
    graph_.removeVertex(vid);
    d.alive = false;
    std::string name = d.id;
    refreshRisk(nullptr);
    record("change", "Device removed: " + name,
           "Vertex deleted with " + std::to_string(before - graph_.edgeCount()) + " incident connections.");
    Json r;
    r["removed"] = name;
    r["connectionsRemoved"] = before - graph_.edgeCount();
    return r;
}

Json Engine::addConnection(const Json& spec) {
    std::string from = spec.str("from"), to = spec.str("to"), proto = spec.str("protocol", "SMB");
    int u = require(from), v = require(to);
    int cid = connect(devices_[u].id, devices_[v].id, proto, spec.str("technique"), spec.num("baseP", -1));
    refreshRisk(nullptr);
    record("change", "Connection added: " + devices_[u].id + " -> " + devices_[v].id,
           proto + " access now possible (p = " + fmt(connections_[cid].p) + ")");
    return connectionJson(connections_[cid]);
}

Json Engine::removeConnection(const std::string& from, const std::string& to) {
    int u = require(from), v = require(to);
    Connection* c = connectionBetween(u, v);
    if (!c) throw EngineError("no connection " + from + " -> " + to);
    c->alive = false;
    graph_.removeEdge(u, v);
    refreshRisk(nullptr);
    record("change", "Connection removed: " + devices_[u].id + " -> " + devices_[v].id, "Edge deleted from adjacency list.");
    Json r;
    r["removed"] = true;
    return r;
}

Json Engine::setConnectionEnabled(const std::string& from, const std::string& to, bool enabled) {
    Json args;
    args["type"] = enabled ? "enableConnection" : "disableConnection";
    args["from"] = from;
    args["to"] = to;
    return applyIntervention(args);
}

Json Engine::updateDevice(const Json& spec) {
    int vid = require(spec.str("id"));
    Device& d = devices_[vid];
    if (spec.has("x")) d.x = spec.num("x");
    if (spec.has("y")) d.y = spec.num("y");
    Json r;
    r["id"] = d.id;
    return r;
}

Json Engine::setCompromised(const std::string& id, bool value) {
    int vid = require(id);
    Device& d = devices_[vid];
    if (d.status == "isolated" && value) throw EngineError(d.id + " is isolated; undo the isolation before marking it compromised");
    d.status = value ? "compromised" : "normal";
    recomputeAllEdges();
    // The AVL risk index is deliberately NOT re-keyed here: running the
    // investigation performs that update so its rotations can be shown.
    investigated_ = false;
    Json data;
    data["device"] = d.id;
    record("compromise", value ? "Simulated compromise: " + d.id : "Compromise cleared: " + d.id,
           value ? d.name + " is now treated as attacker-controlled (simulation, not an observed intrusion)."
                 : d.name + " returned to normal state.",
           data);
    Json r;
    r["device"] = d.id;
    r["status"] = d.status;
    Json src = Json::array();
    for (int s : compromisedSet()) src.push(devices_[s].id);
    r["compromised"] = std::move(src);
    return r;
}

// ============================================================ dispatcher
Json Engine::handle(const std::string& cmd, const Json& a) {
    if (cmd == "ping") { Json r; r["pong"] = true; return r; }
    if (cmd == "scenarios") return scenarios();
    if (cmd == "loadScenario") return loadScenario(a.str("id", "A"));
    if (cmd == "topology") return topology();
    if (cmd == "device") return device(a.str("id"));
    if (cmd == "lookup") return lookup(a.str("key"));
    if (cmd == "search") return search(a.str("prefix"), a.integer("limit", 8));
    if (cmd == "addDevice") return addDevice(a);
    if (cmd == "removeDevice") return removeDevice(a.str("id"));
    if (cmd == "addConnection") return addConnection(a);
    if (cmd == "removeConnection") return removeConnection(a.str("from"), a.str("to"));
    if (cmd == "setConnectionEnabled") return setConnectionEnabled(a.str("from"), a.str("to"), a.boolean("enabled", true));
    if (cmd == "updateDevice") return updateDevice(a);
    if (cmd == "setCompromised") return setCompromised(a.str("id"), a.boolean("value", true));
    if (cmd == "investigate") return investigate(a);
    if (cmd == "traverse") return traverse(a.str("algo", "bfs"), a.str("source"));
    if (cmd == "comparePaths") return comparePaths(a.str("source"), a.str("target"));
    if (cmd == "reachers") return reachers(a.str("target"));
    if (cmd == "blastRadius") return blastRadius();
    if (cmd == "vulnerabilities") return vulnerabilities(a);
    if (cmd == "chokePoints") return chokePoints();
    if (cmd == "riskIndex") return riskIndex(a);
    if (cmd == "explain") return explainDevice(a.str("id"));
    if (cmd == "ask") return ask(a.str("question"));
    if (cmd == "intervene") return applyIntervention(a);
    if (cmd == "undo") return undoIntervention();
    if (cmd == "simulator") return simulatorState();
    if (cmd == "setBaseline") return setBaseline();
    if (cmd == "events") return events();
    if (cmd == "report") return report();
    if (cmd == "overview") return overview();
    if (cmd == "labHash") return labHash(a);
    if (cmd == "labAvl") return labAvl(a);
    if (cmd == "labHeap") return labHeap(a);
    if (cmd == "labTrie") return labTrie(a);
    if (cmd == "labMatrix") return labMatrix();
    if (cmd == "benchmark") return benchmark(a);
    if (cmd == "complexity") return complexity();
    throw EngineError("unknown command '" + cmd + "'");
}

} // namespace sentinel
