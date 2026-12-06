// trie.hpp — prefix tree for indicator / hostname autocomplete.
//
// Each node has one child slot per supported character (a-z, 0-9, '.', '-',
// '_', ':', ' ' => 41 slots), so following one character is O(1) and finding
// the node for a prefix of length L is O(L) regardless of how many words are
// stored. Matching is case-insensitive.
//
// A word can carry several payload ids (e.g. two devices share the owner name
// "finance"), stored at its terminal node.  Every node also counts how many
// words pass through it, so "how many indicators start with 10.20." is O(L).
//
//   insert / erase ..... O(L)
//   startsWith count ... O(L)
//   autocomplete ....... O(L + nodes in the explored subtree), stops at `limit`
#pragma once

#include <string>
#include <vector>

namespace sentinel {

class Trie {
public:
    static constexpr int kAlphabet = 41;

    struct Node {
        Node* child[kAlphabet];
        int passCount = 0;          // words in this subtree
        std::vector<int> payloads;  // ids attached to the word ending here
        Node() { for (auto& c : child) c = nullptr; }
    };

    struct Match {
        std::string word;
        int payload;
    };

    Trie() : root_(new Node()) {}
    ~Trie() { destroy(root_); }
    Trie(const Trie&) = delete;
    Trie& operator=(const Trie&) = delete;

    static int indexOf(char c);   // -1 if unsupported
    static char charAt(int i);
    static std::string normalise(const std::string& s);

    // Attach `payload` to `word`. Returns false if that exact pair already exists.
    bool insert(const std::string& word, int payload);
    // Detach `payload` from `word`; prunes empty branches. Returns false if absent.
    bool erase(const std::string& word, int payload);
    bool contains(const std::string& word) const;
    int countWithPrefix(const std::string& prefix) const;

    // Up to `limit` matches in lexicographic order. nodesVisited receives the
    // number of trie nodes touched (shown in the UI as the operation count).
    std::vector<Match> autocomplete(const std::string& prefix, std::size_t limit, int* nodesVisited = nullptr) const;

    // Number of leading characters of `prefix` that exist as a path in the trie.
    int matchedPrefixLength(const std::string& prefix) const;

    std::size_t words() const { return words_; }
    std::size_t nodes() const { return nodes_; }
    const Node* root() const { return root_; }
    void clear();

private:
    void collect(const Node* n, std::string& buf, std::size_t limit, std::vector<Match>& out, int& visited) const;
    bool eraseAt(Node* n, const std::string& w, std::size_t depth, int payload, bool& removed);
    void destroy(Node* n);

    Node* root_;
    std::size_t words_ = 0;  // distinct (word, payload) pairs
    std::size_t nodes_ = 1;
};

} // namespace sentinel
