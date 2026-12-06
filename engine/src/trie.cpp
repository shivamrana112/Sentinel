#include "sentinel/trie.hpp"

namespace sentinel {

int Trie::indexOf(char c) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    if (c >= 'a' && c <= 'z') return c - 'a';          // 0..25
    if (c >= '0' && c <= '9') return 26 + (c - '0');   // 26..35
    switch (c) {
        case '.': return 36;
        case '-': return 37;
        case '_': return 38;
        case ':': return 39;
        case ' ': return 40;
        default: return -1;
    }
}

char Trie::charAt(int i) {
    if (i < 26) return static_cast<char>('a' + i);
    if (i < 36) return static_cast<char>('0' + (i - 26));
    static const char extra[] = {'.', '-', '_', ':', ' '};
    return extra[i - 36];
}

// Lower-cases and drops characters the trie cannot store.
std::string Trie::normalise(const std::string& s) {
    std::string out;
    for (char c : s) {
        int i = indexOf(c);
        if (i >= 0) out += charAt(i);
    }
    return out;
}

bool Trie::insert(const std::string& raw, int payload) {
    std::string w = normalise(raw);
    if (w.empty()) return false;
    // First check whether the pair exists so passCount stays exact.
    const Node* probe = root_;
    for (char c : w) {
        probe = probe->child[indexOf(c)];
        if (!probe) break;
    }
    if (probe)
        for (int p : probe->payloads)
            if (p == payload) return false;

    Node* n = root_;
    n->passCount++;
    for (char c : w) {
        int i = indexOf(c);
        if (!n->child[i]) {
            n->child[i] = new Node();
            ++nodes_;
        }
        n = n->child[i];
        n->passCount++;
    }
    n->payloads.push_back(payload);
    ++words_;
    return true;
}

bool Trie::eraseAt(Node* n, const std::string& w, std::size_t depth, int payload, bool& removed) {
    if (depth == w.size()) {
        for (std::size_t k = 0; k < n->payloads.size(); ++k) {
            if (n->payloads[k] == payload) {
                n->payloads.erase(n->payloads.begin() + static_cast<long>(k));
                removed = true;
                break;
            }
        }
    } else {
        int i = indexOf(w[depth]);
        Node* c = n->child[i];
        if (!c) return false;
        eraseAt(c, w, depth + 1, payload, removed);
        if (removed && c->passCount == 0) {  // prune the now-empty branch
            destroy(c);
            n->child[i] = nullptr;
        }
    }
    if (removed) n->passCount--;
    return removed;
}

bool Trie::erase(const std::string& raw, int payload) {
    std::string w = normalise(raw);
    if (w.empty()) return false;
    bool removed = false;
    eraseAt(root_, w, 0, payload, removed);
    if (removed) --words_;
    return removed;
}

bool Trie::contains(const std::string& raw) const {
    std::string w = normalise(raw);
    const Node* n = root_;
    for (char c : w) {
        n = n->child[indexOf(c)];
        if (!n) return false;
    }
    return !n->payloads.empty();
}

int Trie::countWithPrefix(const std::string& raw) const {
    std::string w = normalise(raw);
    const Node* n = root_;
    for (char c : w) {
        n = n->child[indexOf(c)];
        if (!n) return 0;
    }
    return n->passCount;
}

int Trie::matchedPrefixLength(const std::string& raw) const {
    std::string w = normalise(raw);
    const Node* n = root_;
    int len = 0;
    for (char c : w) {
        n = n->child[indexOf(c)];
        if (!n) break;
        ++len;
    }
    return len;
}

void Trie::collect(const Node* n, std::string& buf, std::size_t limit, std::vector<Match>& out, int& visited) const {
    if (out.size() >= limit) return;
    ++visited;
    for (int p : n->payloads) {
        if (out.size() >= limit) return;
        out.push_back({buf, p});
    }
    for (int i = 0; i < kAlphabet && out.size() < limit; ++i) {
        if (!n->child[i]) continue;
        buf.push_back(charAt(i));
        collect(n->child[i], buf, limit, out, visited);
        buf.pop_back();
    }
}

std::vector<Trie::Match> Trie::autocomplete(const std::string& raw, std::size_t limit, int* nodesVisited) const {
    std::vector<Match> out;
    std::string w = normalise(raw);
    int visited = 0;
    const Node* n = root_;
    for (char c : w) {
        ++visited;
        n = n->child[indexOf(c)];
        if (!n) {
            if (nodesVisited) *nodesVisited = visited;
            return out;  // missing prefix -> no suggestions
        }
    }
    std::string buf = w;
    collect(n, buf, limit, out, visited);
    if (nodesVisited) *nodesVisited = visited;
    return out;
}

void Trie::destroy(Node* n) {
    if (!n) return;
    for (auto* c : n->child) destroy(c);
    if (n != root_) --nodes_;
    delete n;
}

void Trie::clear() {
    for (auto*& c : root_->child) {
        destroy(c);
        c = nullptr;
    }
    root_->passCount = 0;
    root_->payloads.clear();
    words_ = 0;
    nodes_ = 1;
}

} // namespace sentinel
