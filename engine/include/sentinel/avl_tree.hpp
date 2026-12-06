// avl_tree.hpp — a self-balancing binary search tree (Adelson-Velsky & Landis).
//
// Sentinel keeps two AVL indexes:
//   * the device RISK index   key = (risk score descending, device id)
//   * the vulnerability SEVERITY index   key = (CVSS descending, record id)
// An in-order walk therefore lists "most dangerous first" in O(n), the top-k in
// O(log n + k), and a score band ("everything between 70 and 100") is a range
// query in O(log n + k).
//
// Balance factor bf(n) = height(left) - height(right) must stay in {-1, 0, 1}.
// After every insert/erase we walk back up the path and repair any node with
// |bf| = 2 using one of four cases:
//   LL (left-left)   -> single right rotation
//   RR (right-right) -> single left rotation
//   LR (left-right)  -> left rotation on the child, then right rotation
//   RL (right-left)  -> right rotation on the child, then left rotation
// Height is therefore O(log n) and insert / erase / find are O(log n).
#pragma once

#include <functional>
#include <string>
#include <vector>

namespace sentinel {

struct AvlRotation {
    std::string kind;  // "LL", "RR", "LR" or "RL"
    std::string pivot; // printable key of the node that was out of balance
    std::string during; // "insert" or "erase"
};

template <typename Key, typename Value, typename Less = std::less<Key>>
class AvlTree {
public:
    struct Node {
        Key key;
        Value value;
        int height;
        Node* left;
        Node* right;
    };

    AvlTree() = default;
    ~AvlTree() { destroy(root_); }
    AvlTree(const AvlTree&) = delete;
    AvlTree& operator=(const AvlTree&) = delete;

    // Optional: turn keys into readable text for the rotation log.
    std::function<std::string(const Key&)> keyToString;
    std::vector<AvlRotation>* rotationLog = nullptr;

    long long rotations = 0;     // single rotations performed (a double = 2)
    long long comparisons = 0;

    std::size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    int height() const { return h(root_); }
    const Node* root() const { return root_; }

    // Returns false (and overwrites the value) if the key already existed.
    bool insert(const Key& k, const Value& v) {
        bool inserted = false;
        op_ = "insert";
        root_ = insertAt(root_, k, v, inserted);
        if (inserted) ++size_;
        return inserted;
    }

    bool erase(const Key& k) {
        bool erased = false;
        op_ = "erase";
        root_ = eraseAt(root_, k, erased);
        if (erased) --size_;
        return erased;
    }

    const Value* find(const Key& k) const {
        const Node* n = root_;
        while (n) {
            if (less_(k, n->key)) n = n->left;
            else if (less_(n->key, k)) n = n->right;
            else return &n->value;
        }
        return nullptr;
    }

    // Number of nodes visited while searching (for the Lab's op counter).
    int searchDepth(const Key& k) const {
        int d = 0;
        const Node* n = root_;
        while (n) {
            ++d;
            if (less_(k, n->key)) n = n->left;
            else if (less_(n->key, k)) n = n->right;
            else return d;
        }
        return -d;  // negative: not found after d visits
    }

    template <typename F>
    void inorder(F fn) const { inorderAt(root_, fn); }

    // Visit keys in [lo, hi] in order, pruning subtrees that cannot contain them.
    template <typename F>
    void range(const Key& lo, const Key& hi, F fn) const { rangeAt(root_, lo, hi, fn); }

    // First k keys of the in-order sequence, stopping early: O(log n + k).
    template <typename F>
    void firstK(std::size_t k, F fn) const {
        std::size_t seen = 0;
        firstKAt(root_, k, seen, fn);
    }

    void clear() {
        destroy(root_);
        root_ = nullptr;
        size_ = 0;
    }

    // Verifies BST ordering, stored heights and |bf| <= 1. Used by unit tests.
    bool validate() const {
        int hh = 0;
        return validateAt(root_, nullptr, nullptr, hh);
    }

private:
    static int h(const Node* n) { return n ? n->height : 0; }
    static int bf(const Node* n) { return n ? h(n->left) - h(n->right) : 0; }
    static void update(Node* n) {
        int hl = h(n->left), hr = h(n->right);
        n->height = 1 + (hl > hr ? hl : hr);
    }

    Node* rotateRight(Node* y) {
        ++rotations;
        Node* x = y->left;
        y->left = x->right;
        x->right = y;
        update(y);
        update(x);
        return x;
    }
    Node* rotateLeft(Node* x) {
        ++rotations;
        Node* y = x->right;
        x->right = y->left;
        y->left = x;
        update(x);
        update(y);
        return y;
    }
    void log(const char* kind, const Node* n) {
        if (rotationLog) rotationLog->push_back({kind, keyToString ? keyToString(n->key) : std::string(), op_});
    }

    Node* rebalance(Node* n) {
        update(n);
        int b = bf(n);
        if (b > 1) {
            if (bf(n->left) >= 0) {           // LL
                log("LL", n);
                return rotateRight(n);
            }
            log("LR", n);                      // LR
            n->left = rotateLeft(n->left);
            return rotateRight(n);
        }
        if (b < -1) {
            if (bf(n->right) <= 0) {          // RR
                log("RR", n);
                return rotateLeft(n);
            }
            log("RL", n);                      // RL
            n->right = rotateRight(n->right);
            return rotateLeft(n);
        }
        return n;
    }

    Node* insertAt(Node* n, const Key& k, const Value& v, bool& inserted) {
        if (!n) {
            inserted = true;
            return new Node{k, v, 1, nullptr, nullptr};
        }
        ++comparisons;
        if (less_(k, n->key)) n->left = insertAt(n->left, k, v, inserted);
        else if (less_(n->key, k)) n->right = insertAt(n->right, k, v, inserted);
        else {
            n->value = v;
            return n;
        }
        return rebalance(n);
    }

    Node* eraseAt(Node* n, const Key& k, bool& erased) {
        if (!n) return nullptr;
        ++comparisons;
        if (less_(k, n->key)) n->left = eraseAt(n->left, k, erased);
        else if (less_(n->key, k)) n->right = eraseAt(n->right, k, erased);
        else {
            erased = true;
            if (!n->left || !n->right) {
                Node* child = n->left ? n->left : n->right;
                delete n;
                return child;  // may be nullptr
            }
            // Two children: copy the in-order successor, then delete it below.
            Node* s = n->right;
            while (s->left) s = s->left;
            n->key = s->key;
            n->value = s->value;
            bool dummy = false;
            n->right = eraseAt(n->right, s->key, dummy);
        }
        return rebalance(n);
    }

    template <typename F>
    void inorderAt(const Node* n, F& fn) const {
        if (!n) return;
        inorderAt(n->left, fn);
        fn(n->key, n->value);
        inorderAt(n->right, fn);
    }
    template <typename F>
    void rangeAt(const Node* n, const Key& lo, const Key& hi, F& fn) const {
        if (!n) return;
        if (less_(lo, n->key)) rangeAt(n->left, lo, hi, fn);
        if (!less_(n->key, lo) && !less_(hi, n->key)) fn(n->key, n->value);
        if (less_(n->key, hi)) rangeAt(n->right, lo, hi, fn);
    }
    template <typename F>
    void firstKAt(const Node* n, std::size_t k, std::size_t& seen, F& fn) const {
        if (!n || seen >= k) return;
        firstKAt(n->left, k, seen, fn);
        if (seen >= k) return;
        fn(n->key, n->value);
        ++seen;
        firstKAt(n->right, k, seen, fn);
    }
    bool validateAt(const Node* n, const Key* lo, const Key* hi, int& height) const {
        if (!n) { height = 0; return true; }
        if (lo && !less_(*lo, n->key)) return false;
        if (hi && !less_(n->key, *hi)) return false;
        int hl = 0, hr = 0;
        if (!validateAt(n->left, lo, &n->key, hl)) return false;
        if (!validateAt(n->right, &n->key, hi, hr)) return false;
        height = 1 + (hl > hr ? hl : hr);
        if (height != n->height) return false;
        int b = hl - hr;
        return b >= -1 && b <= 1;
    }
    void destroy(Node* n) {
        if (!n) return;
        destroy(n->left);
        destroy(n->right);
        delete n;
    }

    Node* root_ = nullptr;
    std::size_t size_ = 0;
    Less less_{};
    const char* op_ = "insert";
};

} // namespace sentinel
