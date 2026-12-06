// hash_table.hpp — two custom hash tables mapping string keys to int values.
//
//   ChainedHashTable          separate chaining (array of singly-linked lists).
//                             Used for the device-ID index.
//   OpenAddressingHashTable   linear probing with tombstones.
//                             Used for the IP-address index.
//
// Both use the same polynomial rolling hash so the DSA Lab can show identical
// keys colliding under the two strategies, and both resize (double the bucket
// array and rehash every key) when the load factor passes a threshold.
//
// Expected complexity with a good hash and bounded load factor:
//   insert / find / erase ... O(1) average, O(n) worst case (all keys collide)
//   resize .................. O(n), amortised O(1) per insert because capacity doubles
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace sentinel {

// Polynomial rolling hash: h = sum s[i] * 31^(n-1-i)  (mod 2^64).
inline std::uint64_t polyHash(const std::string& s) {
    std::uint64_t h = 0;
    for (unsigned char c : s) h = h * 31u + c;
    return h;
}

struct HashStats {
    long long inserts = 0;
    long long lookups = 0;
    long long probes = 0;      // buckets / chain nodes inspected
    long long collisions = 0;  // inserts that landed on an occupied home bucket
    long long resizes = 0;
    void reset() { *this = HashStats{}; }
};

// Result of a single lookup, returned to the UI so it can show the probe path.
struct ProbeTrace {
    bool found = false;
    int value = -1;
    std::size_t homeBucket = 0;
    std::vector<std::size_t> visited;  // bucket indices (open) or chain positions (chained)
};

// ============================================================ separate chaining
class ChainedHashTable {
    struct Node {
        std::string key;
        int value;
        Node* next;
    };

public:
    explicit ChainedHashTable(std::size_t capacity = 16, double maxLoad = 0.75);
    ~ChainedHashTable();
    ChainedHashTable(const ChainedHashTable&) = delete;
    ChainedHashTable& operator=(const ChainedHashTable&) = delete;

    // Returns false if the key already exists (value is then updated).
    bool insert(const std::string& key, int value);
    bool find(const std::string& key, int& out) const;
    ProbeTrace trace(const std::string& key) const;
    bool erase(const std::string& key);
    void clear();

    std::size_t size() const { return size_; }
    std::size_t capacity() const { return cap_; }
    double loadFactor() const { return cap_ ? static_cast<double>(size_) / cap_ : 0; }
    std::size_t bucketOf(const std::string& key) const { return polyHash(key) % cap_; }
    std::size_t longestChain() const;
    bool autoResize = true;

    // Snapshot for visualisation: one entry per bucket, keys in chain order.
    std::vector<std::vector<std::string>> buckets() const;
    void forEach(void (*fn)(const std::string&, int, void*), void* ctx) const;

    mutable HashStats stats;

private:
    void rehash(std::size_t newCap);
    Node** table_;
    std::size_t cap_;
    std::size_t size_ = 0;
    double maxLoad_;
};

// ======================================================== open addressing
class OpenAddressingHashTable {
    enum class State : unsigned char { Empty, Occupied, Deleted };
    struct Slot {
        std::string key;
        int value = -1;
        State state = State::Empty;
    };

public:
    explicit OpenAddressingHashTable(std::size_t capacity = 16, double maxLoad = 0.6);
    ~OpenAddressingHashTable();
    OpenAddressingHashTable(const OpenAddressingHashTable&) = delete;
    OpenAddressingHashTable& operator=(const OpenAddressingHashTable&) = delete;

    bool insert(const std::string& key, int value);
    bool find(const std::string& key, int& out) const;
    ProbeTrace trace(const std::string& key) const;
    bool erase(const std::string& key);
    void clear();

    std::size_t size() const { return size_; }
    std::size_t capacity() const { return cap_; }
    std::size_t tombstones() const { return deleted_; }
    double loadFactor() const { return cap_ ? static_cast<double>(size_) / cap_ : 0; }
    std::size_t bucketOf(const std::string& key) const { return polyHash(key) % cap_; }
    bool autoResize = true;

    // Snapshot: per slot -> "" (empty), "\x7f" (tombstone) or the key.
    struct SlotView {
        std::string key;
        int state;  // 0 empty, 1 occupied, 2 deleted
        std::size_t home;
    };
    std::vector<SlotView> slots() const;

    mutable HashStats stats;

private:
    void rehash(std::size_t newCap);
    Slot* table_;
    std::size_t cap_;
    std::size_t size_ = 0;
    std::size_t deleted_ = 0;
    double maxLoad_;
};

} // namespace sentinel
