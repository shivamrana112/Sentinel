// linear.hpp — custom linear data structures used by the engine.
//
//   CircularQueue<T>   array-backed ring buffer. Used as the BFS frontier.
//   LinkedStack<T>     singly-linked stack. Used for iterative DFS and the
//                      What-If "undo intervention" history.
//   DoublyLinkedList<T> used for the investigation event timeline, so the
//                      replay UI can walk forwards and backwards in O(1).
#pragma once

#include <cstddef>
#include <stdexcept>
#include <utility>

namespace sentinel {

// ============================================================ CircularQueue
// enqueue / dequeue / front: O(1) amortised (O(n) only when the buffer grows).
template <typename T>
class CircularQueue {
public:
    explicit CircularQueue(std::size_t capacity = 16)
        : cap_(capacity < 2 ? 2 : capacity), data_(new T[cap_]) {}
    ~CircularQueue() { delete[] data_; }
    CircularQueue(const CircularQueue&) = delete;
    CircularQueue& operator=(const CircularQueue&) = delete;

    void enqueue(const T& v) {
        if (size_ == cap_) grow();
        data_[(head_ + size_) % cap_] = v;
        ++size_;
    }
    T dequeue() {
        if (size_ == 0) throw std::underflow_error("dequeue from empty queue");
        T v = data_[head_];
        head_ = (head_ + 1) % cap_;
        --size_;
        return v;
    }
    const T& front() const {
        if (size_ == 0) throw std::underflow_error("front of empty queue");
        return data_[head_];
    }
    bool empty() const { return size_ == 0; }
    std::size_t size() const { return size_; }

private:
    void grow() {
        std::size_t ncap = cap_ * 2;
        T* nd = new T[ncap];
        for (std::size_t i = 0; i < size_; ++i) nd[i] = data_[(head_ + i) % cap_];
        delete[] data_;
        data_ = nd;
        cap_ = ncap;
        head_ = 0;
    }
    std::size_t cap_;
    T* data_;
    std::size_t head_ = 0;
    std::size_t size_ = 0;
};

// ============================================================== LinkedStack
// push / pop / top: O(1).
template <typename T>
class LinkedStack {
    struct Node {
        T value;
        Node* next;
    };

public:
    LinkedStack() = default;
    ~LinkedStack() { clear(); }
    LinkedStack(const LinkedStack&) = delete;
    LinkedStack& operator=(const LinkedStack&) = delete;

    void push(T v) {
        top_ = new Node{std::move(v), top_};
        ++size_;
    }
    T pop() {
        if (!top_) throw std::underflow_error("pop from empty stack");
        Node* n = top_;
        T v = std::move(n->value);
        top_ = n->next;
        delete n;
        --size_;
        return v;
    }
    const T& top() const {
        if (!top_) throw std::underflow_error("top of empty stack");
        return top_->value;
    }
    bool empty() const { return top_ == nullptr; }
    std::size_t size() const { return size_; }
    void clear() {
        while (top_) {
            Node* n = top_;
            top_ = n->next;
            delete n;
        }
        size_ = 0;
    }
    // Visit from top to bottom without popping.
    template <typename F>
    void forEach(F fn) const {
        for (Node* n = top_; n; n = n->next) fn(n->value);
    }

private:
    Node* top_ = nullptr;
    std::size_t size_ = 0;
};

// ========================================================= DoublyLinkedList
// pushBack: O(1). Forward / backward iteration: O(1) per step.
// at(i) walks from the nearer end: O(min(i, n-i)).
template <typename T>
class DoublyLinkedList {
public:
    struct Node {
        T value;
        Node* prev;
        Node* next;
    };

    DoublyLinkedList() = default;
    ~DoublyLinkedList() { clear(); }
    DoublyLinkedList(const DoublyLinkedList&) = delete;
    DoublyLinkedList& operator=(const DoublyLinkedList&) = delete;

    void pushBack(T v) {
        Node* n = new Node{std::move(v), tail_, nullptr};
        if (tail_) tail_->next = n; else head_ = n;
        tail_ = n;
        ++size_;
    }
    void popFront() {
        if (!head_) return;
        Node* n = head_;
        head_ = n->next;
        if (head_) head_->prev = nullptr; else tail_ = nullptr;
        delete n;
        --size_;
    }
    void clear() {
        while (head_) popFront();
    }
    const Node* head() const { return head_; }
    const Node* tail() const { return tail_; }
    std::size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }

    const T& at(std::size_t i) const {
        if (i >= size_) throw std::out_of_range("list index out of range");
        if (i < size_ / 2) {
            const Node* n = head_;
            while (i--) n = n->next;
            return n->value;
        }
        const Node* n = tail_;
        for (std::size_t k = size_ - 1; k > i; --k) n = n->prev;
        return n->value;
    }

private:
    Node* head_ = nullptr;
    Node* tail_ = nullptr;
    std::size_t size_ = 0;
};

} // namespace sentinel
