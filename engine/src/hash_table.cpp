#include "sentinel/hash_table.hpp"

#include <stdexcept>

namespace sentinel {

// ============================================================ ChainedHashTable
ChainedHashTable::ChainedHashTable(std::size_t capacity, double maxLoad)
    : table_(nullptr), cap_(capacity < 1 ? 1 : capacity), maxLoad_(maxLoad) {
    table_ = new Node*[cap_];
    for (std::size_t i = 0; i < cap_; ++i) table_[i] = nullptr;
}

ChainedHashTable::~ChainedHashTable() {
    clear();
    delete[] table_;
}

void ChainedHashTable::clear() {
    for (std::size_t i = 0; i < cap_; ++i) {
        Node* n = table_[i];
        while (n) {
            Node* nx = n->next;
            delete n;
            n = nx;
        }
        table_[i] = nullptr;
    }
    size_ = 0;
}

bool ChainedHashTable::insert(const std::string& key, int value) {
    ++stats.inserts;
    std::size_t b = bucketOf(key);
    for (Node* n = table_[b]; n; n = n->next) {
        ++stats.probes;
        if (n->key == key) {
            n->value = value;
            return false;
        }
    }
    if (table_[b]) ++stats.collisions;
    table_[b] = new Node{key, value, table_[b]};  // insert at chain head: O(1)
    ++size_;
    if (autoResize && loadFactor() > maxLoad_) rehash(cap_ * 2);
    return true;
}

bool ChainedHashTable::find(const std::string& key, int& out) const {
    ++stats.lookups;
    for (Node* n = table_[bucketOf(key)]; n; n = n->next) {
        ++stats.probes;
        if (n->key == key) {
            out = n->value;
            return true;
        }
    }
    return false;
}

ProbeTrace ChainedHashTable::trace(const std::string& key) const {
    ProbeTrace t;
    t.homeBucket = bucketOf(key);
    std::size_t pos = 0;
    for (Node* n = table_[t.homeBucket]; n; n = n->next, ++pos) {
        t.visited.push_back(pos);
        if (n->key == key) {
            t.found = true;
            t.value = n->value;
            break;
        }
    }
    return t;
}

bool ChainedHashTable::erase(const std::string& key) {
    std::size_t b = bucketOf(key);
    Node* prev = nullptr;
    for (Node* n = table_[b]; n; prev = n, n = n->next) {
        if (n->key == key) {
            if (prev) prev->next = n->next; else table_[b] = n->next;
            delete n;
            --size_;
            return true;
        }
    }
    return false;
}

std::size_t ChainedHashTable::longestChain() const {
    std::size_t best = 0;
    for (std::size_t i = 0; i < cap_; ++i) {
        std::size_t len = 0;
        for (Node* n = table_[i]; n; n = n->next) ++len;
        if (len > best) best = len;
    }
    return best;
}

std::vector<std::vector<std::string>> ChainedHashTable::buckets() const {
    std::vector<std::vector<std::string>> out(cap_);
    for (std::size_t i = 0; i < cap_; ++i)
        for (Node* n = table_[i]; n; n = n->next) out[i].push_back(n->key);
    return out;
}

void ChainedHashTable::forEach(void (*fn)(const std::string&, int, void*), void* ctx) const {
    for (std::size_t i = 0; i < cap_; ++i)
        for (Node* n = table_[i]; n; n = n->next) fn(n->key, n->value, ctx);
}

void ChainedHashTable::rehash(std::size_t newCap) {
    ++stats.resizes;
    Node** old = table_;
    std::size_t oldCap = cap_;
    table_ = new Node*[newCap];
    for (std::size_t i = 0; i < newCap; ++i) table_[i] = nullptr;
    cap_ = newCap;
    // Relink existing nodes into the new bucket array (no reallocation of nodes).
    for (std::size_t i = 0; i < oldCap; ++i) {
        Node* n = old[i];
        while (n) {
            Node* nx = n->next;
            std::size_t b = bucketOf(n->key);
            n->next = table_[b];
            table_[b] = n;
            n = nx;
        }
    }
    delete[] old;
}

// ===================================================== OpenAddressingHashTable
OpenAddressingHashTable::OpenAddressingHashTable(std::size_t capacity, double maxLoad)
    : table_(nullptr), cap_(capacity < 2 ? 2 : capacity), maxLoad_(maxLoad) {
    if (maxLoad_ >= 1.0) throw std::invalid_argument("open addressing needs load factor < 1");
    table_ = new Slot[cap_];
}

OpenAddressingHashTable::~OpenAddressingHashTable() { delete[] table_; }

void OpenAddressingHashTable::clear() {
    for (std::size_t i = 0; i < cap_; ++i) table_[i] = Slot{};
    size_ = deleted_ = 0;
}

bool OpenAddressingHashTable::insert(const std::string& key, int value) {
    ++stats.inserts;
    // Grow before inserting so the probe loop always finds a free slot.
    // Tombstones count toward the load because they lengthen probe sequences.
    if (autoResize && static_cast<double>(size_ + deleted_ + 1) / cap_ > maxLoad_) rehash(cap_ * 2);
    if (size_ + deleted_ + 1 > cap_) rehash(cap_);  // only tombstones left: clean them

    std::size_t home = bucketOf(key);
    std::size_t firstTomb = cap_;  // remember first tombstone to reuse it
    for (std::size_t k = 0; k < cap_; ++k) {
        std::size_t i = (home + k) % cap_;  // linear probing
        ++stats.probes;
        Slot& s = table_[i];
        if (s.state == State::Empty) {
            if (k > 0) ++stats.collisions;
            std::size_t target = firstTomb != cap_ ? firstTomb : i;
            if (table_[target].state == State::Deleted) --deleted_;
            table_[target].key = key;
            table_[target].value = value;
            table_[target].state = State::Occupied;
            ++size_;
            return true;
        }
        if (s.state == State::Deleted) {
            if (firstTomb == cap_) firstTomb = i;
        } else if (s.key == key) {
            s.value = value;
            return false;
        }
    }
    // Table scanned completely without an Empty slot: reuse a tombstone.
    if (firstTomb != cap_) {
        table_[firstTomb] = Slot{key, value, State::Occupied};
        --deleted_;
        ++size_;
        ++stats.collisions;
        return true;
    }
    throw std::runtime_error("open addressing table is full");
}

bool OpenAddressingHashTable::find(const std::string& key, int& out) const {
    ++stats.lookups;
    std::size_t home = bucketOf(key);
    for (std::size_t k = 0; k < cap_; ++k) {
        const Slot& s = table_[(home + k) % cap_];
        ++stats.probes;
        if (s.state == State::Empty) return false;  // a gap ends the probe chain
        if (s.state == State::Occupied && s.key == key) {
            out = s.value;
            return true;
        }
    }
    return false;
}

ProbeTrace OpenAddressingHashTable::trace(const std::string& key) const {
    ProbeTrace t;
    t.homeBucket = bucketOf(key);
    for (std::size_t k = 0; k < cap_; ++k) {
        std::size_t i = (t.homeBucket + k) % cap_;
        const Slot& s = table_[i];
        t.visited.push_back(i);
        if (s.state == State::Empty) break;
        if (s.state == State::Occupied && s.key == key) {
            t.found = true;
            t.value = s.value;
            break;
        }
    }
    return t;
}

bool OpenAddressingHashTable::erase(const std::string& key) {
    std::size_t home = bucketOf(key);
    for (std::size_t k = 0; k < cap_; ++k) {
        Slot& s = table_[(home + k) % cap_];
        if (s.state == State::Empty) return false;
        if (s.state == State::Occupied && s.key == key) {
            // Leave a tombstone: emptying the slot would break the probe chain
            // of any key that was displaced past this position.
            s.state = State::Deleted;
            s.key.clear();
            --size_;
            ++deleted_;
            return true;
        }
    }
    return false;
}

std::vector<OpenAddressingHashTable::SlotView> OpenAddressingHashTable::slots() const {
    std::vector<SlotView> out;
    out.reserve(cap_);
    for (std::size_t i = 0; i < cap_; ++i) {
        const Slot& s = table_[i];
        int st = s.state == State::Empty ? 0 : (s.state == State::Occupied ? 1 : 2);
        out.push_back({s.key, st, st == 1 ? bucketOf(s.key) : i});
    }
    return out;
}

void OpenAddressingHashTable::rehash(std::size_t newCap) {
    ++stats.resizes;
    Slot* old = table_;
    std::size_t oldCap = cap_;
    table_ = new Slot[newCap];
    cap_ = newCap;
    size_ = deleted_ = 0;
    for (std::size_t i = 0; i < oldCap; ++i) {
        if (old[i].state != State::Occupied) continue;  // tombstones are dropped
        std::size_t home = bucketOf(old[i].key);
        for (std::size_t k = 0; k < cap_; ++k) {
            Slot& s = table_[(home + k) % cap_];
            if (s.state == State::Empty) {
                s = Slot{old[i].key, old[i].value, State::Occupied};
                ++size_;
                break;
            }
        }
    }
    delete[] old;
}

} // namespace sentinel
