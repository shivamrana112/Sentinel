// min_heap.hpp — an INDEXED binary min-heap.
//
// Each element is identified by an integer handle (a vertex id, a vulnerability
// record id, ...) and carries a double key. Because we track where every handle
// currently sits inside the heap array (pos_), we can change a key in
// O(log n) — this is the "decrease-key" operation Dijkstra needs, and the
// "priority update" the investigation queue needs when a re-scan changes a
// device's risk.
//
// Layout: heap_[0..size-1] is a complete binary tree stored level by level.
//   parent(i) = (i-1)/2, left(i) = 2i+1, right(i) = 2i+2.
// Invariant: key(heap_[i]) <= key(children). Ties are broken by the smaller
// handle so that results are fully deterministic.
//
// Complexity:
//   push, pop, updateKey, remove ... O(log n)
//   top, contains, keyOf ........... O(1)
//   build (Floyd's heapify) ........ O(n)
#pragma once

#include <cstddef>
#include <stdexcept>
#include <vector>

namespace sentinel {

struct HeapStats {
    long long comparisons = 0;
    long long swaps = 0;
    void reset() { comparisons = swaps = 0; }
};

// One primitive movement inside the heap, recorded for animation in the UI.
struct HeapMove {
    int i;  // array index
    int j;  // array index swapped with i
};

class IndexedMinHeap {
public:
    explicit IndexedMinHeap(int handleCapacity = 16) { ensureHandle(handleCapacity - 1); }
    ~IndexedMinHeap() {
        delete[] heap_;
        delete[] pos_;
        delete[] key_;
    }
    IndexedMinHeap(const IndexedMinHeap&) = delete;
    IndexedMinHeap& operator=(const IndexedMinHeap&) = delete;

    bool empty() const { return size_ == 0; }
    int size() const { return size_; }
    bool contains(int h) const { return h >= 0 && h < cap_ && pos_[h] >= 0; }
    double keyOf(int h) const {
        if (!contains(h)) throw std::out_of_range("handle not in heap");
        return key_[h];
    }

    void push(int h, double key) {
        if (h < 0) throw std::invalid_argument("negative heap handle");
        ensureHandle(h);
        if (pos_[h] >= 0) throw std::invalid_argument("handle already in heap");
        if (size_ == heapCap_) growHeap();
        heap_[size_] = h;
        pos_[h] = size_;
        key_[h] = key;
        ++size_;
        siftUp(size_ - 1);
    }

    int top() const {
        if (size_ == 0) throw std::underflow_error("top of empty heap");
        return heap_[0];
    }

    // extract-min
    int pop() {
        if (size_ == 0) throw std::underflow_error("pop from empty heap");
        int h = heap_[0];
        swapAt(0, size_ - 1);
        --size_;
        pos_[h] = -1;
        if (size_ > 0) siftDown(0);
        return h;
    }

    // Change the key of an element already in the heap (decrease OR increase).
    void updateKey(int h, double key) {
        if (!contains(h)) throw std::out_of_range("updateKey: handle not in heap");
        double old = key_[h];
        key_[h] = key;
        if (key < old) siftUp(pos_[h]);
        else siftDown(pos_[h]);
    }

    // Arbitrary deletion: move last element into the hole, then restore order.
    void remove(int h) {
        if (!contains(h)) throw std::out_of_range("remove: handle not in heap");
        int i = pos_[h];
        swapAt(i, size_ - 1);
        --size_;
        pos_[h] = -1;
        if (i < size_) {
            siftUp(i);
            siftDown(pos_[heap_[i]]);
        }
    }

    // Floyd's bottom-up heapify: O(n). Replaces current contents.
    void build(const std::vector<int>& handles, const std::vector<double>& keys) {
        if (handles.size() != keys.size()) throw std::invalid_argument("build: size mismatch");
        clear();
        for (std::size_t k = 0; k < handles.size(); ++k) {
            int h = handles[k];
            ensureHandle(h);
            if (pos_[h] >= 0) throw std::invalid_argument("build: duplicate handle");
            if (size_ == heapCap_) growHeap();
            heap_[size_] = h;
            pos_[h] = size_;
            key_[h] = keys[k];
            ++size_;
        }
        for (int i = size_ / 2 - 1; i >= 0; --i) siftDown(i);
    }

    void clear() {
        for (int i = 0; i < size_; ++i) pos_[heap_[i]] = -1;
        size_ = 0;
    }

    // Raw array view (index order), for visualisation.
    int at(int i) const { return heap_[i]; }

    HeapStats stats;
    std::vector<HeapMove>* moveLog = nullptr;  // optional: record swaps for animation

private:
    bool less(int a, int b) {
        ++stats.comparisons;
        if (key_[a] != key_[b]) return key_[a] < key_[b];
        return a < b;  // deterministic tie-break
    }
    void swapAt(int i, int j) {
        if (i == j) return;
        ++stats.swaps;
        if (moveLog) moveLog->push_back({i, j});
        int hi = heap_[i], hj = heap_[j];
        heap_[i] = hj;
        heap_[j] = hi;
        pos_[hj] = i;
        pos_[hi] = j;
    }
    void siftUp(int i) {
        while (i > 0) {
            int p = (i - 1) / 2;
            if (!less(heap_[i], heap_[p])) break;
            swapAt(i, p);
            i = p;
        }
    }
    void siftDown(int i) {
        while (true) {
            int l = 2 * i + 1, r = l + 1, best = i;
            if (l < size_ && less(heap_[l], heap_[best])) best = l;
            if (r < size_ && less(heap_[r], heap_[best])) best = r;
            if (best == i) break;
            swapAt(i, best);
            i = best;
        }
    }
    void ensureHandle(int h) {
        if (h < cap_) return;
        int ncap = cap_ < 16 ? 16 : cap_;
        while (ncap <= h) ncap *= 2;
        int* npos = new int[ncap];
        double* nkey = new double[ncap];
        for (int i = 0; i < ncap; ++i) { npos[i] = -1; nkey[i] = 0; }
        for (int i = 0; i < cap_; ++i) { npos[i] = pos_[i]; nkey[i] = key_[i]; }
        delete[] pos_;
        delete[] key_;
        pos_ = npos;
        key_ = nkey;
        cap_ = ncap;
        if (!heap_) { heapCap_ = 16; heap_ = new int[heapCap_]; }
    }
    void growHeap() {
        int ncap = heapCap_ * 2;
        int* nh = new int[ncap];
        for (int i = 0; i < size_; ++i) nh[i] = heap_[i];
        delete[] heap_;
        heap_ = nh;
        heapCap_ = ncap;
    }

    int* heap_ = nullptr;   // heap-ordered handles
    int heapCap_ = 0;
    int* pos_ = nullptr;    // handle -> index in heap_, or -1
    double* key_ = nullptr; // handle -> key
    int cap_ = 0;           // handle capacity
    int size_ = 0;
};

} // namespace sentinel
