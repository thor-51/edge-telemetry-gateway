// Fixed-capacity ring buffers used between the sensor (producer) thread and
// the network sender (consumer) thread.
//
// SpscRingBuffer  - lock-free single-producer / single-consumer queue.
// MutexRingBuffer - same interface guarded by a std::mutex; kept as a baseline
//                   for the benchmark and as a drop-in fallback.
//
// Both store elements inline in a std::array, so they never touch the heap
// after construction. Capacity is a compile-time power of two so the index
// wrap is a single AND instead of a modulo.
#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <mutex>
#include <type_traits>

namespace etg {

// 64 bytes covers x86-64 and most aarch64 cores (Cortex-A, Kryo). We avoid
// std::hardware_destructive_interference_size because GCC warns that its value
// is ABI-unstable.
inline constexpr std::size_t kCacheLine = 64;

template <typename T, std::size_t Capacity>
class SpscRingBuffer {
    static_assert(Capacity >= 2, "capacity must be at least 2");
    static_assert((Capacity & (Capacity - 1)) == 0, "capacity must be a power of two");
    static_assert(std::is_trivially_copyable_v<T>, "elements are copied by value");

public:
    SpscRingBuffer() = default;
    SpscRingBuffer(const SpscRingBuffer&) = delete;
    SpscRingBuffer& operator=(const SpscRingBuffer&) = delete;
    SpscRingBuffer(SpscRingBuffer&&) = delete;
    SpscRingBuffer& operator=(SpscRingBuffer&&) = delete;

    static constexpr std::size_t capacity() noexcept { return Capacity; }

    // Producer thread only. Returns false when the buffer is full.
    bool try_push(const T& value) noexcept {
        const std::size_t head = head_.load(std::memory_order_relaxed);
        if (head - tail_cache_ == Capacity) {
            // Looks full from our stale view; refresh the consumer's position.
            tail_cache_ = tail_.load(std::memory_order_acquire);
            if (head - tail_cache_ == Capacity) {
                return false;
            }
        }
        slots_[head & kMask] = value;
        // Release: the slot write above becomes visible before the new head.
        head_.store(head + 1, std::memory_order_release);
        return true;
    }

    // Consumer thread only. Returns false when the buffer is empty.
    bool try_pop(T& out) noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed);
        if (tail == head_cache_) {
            head_cache_ = head_.load(std::memory_order_acquire);
            if (tail == head_cache_) {
                return false;
            }
        }
        out = slots_[tail & kMask];
        // Release: we are done reading the slot before handing it back.
        tail_.store(tail + 1, std::memory_order_release);
        return true;
    }

    // Consumer thread only. Pops up to max_items in one go and publishes the
    // new tail once, which is much cheaper than max_items separate pops.
    std::size_t pop_bulk(T* out, std::size_t max_items) noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed);
        std::size_t available = head_cache_ - tail;
        if (available == 0) {
            head_cache_ = head_.load(std::memory_order_acquire);
            available = head_cache_ - tail;
            if (available == 0) {
                return 0;
            }
        }
        const std::size_t n = std::min(available, max_items);
        for (std::size_t i = 0; i < n; ++i) {
            out[i] = slots_[(tail + i) & kMask];
        }
        tail_.store(tail + n, std::memory_order_release);
        return n;
    }

    // Safe from any thread, but only a snapshot.
    std::size_t size_approx() const noexcept {
        const std::size_t tail = tail_.load(std::memory_order_acquire);
        const std::size_t head = head_.load(std::memory_order_acquire);
        return head - tail;  // unsigned wrap-around is well defined
    }
    bool empty_approx() const noexcept { return size_approx() == 0; }

private:
    static constexpr std::size_t kMask = Capacity - 1;

    // Producer-owned cache line: the write index plus the producer's cached
    // copy of the read index (refreshed only when the buffer looks full).
    alignas(kCacheLine) std::atomic<std::size_t> head_{0};
    std::size_t tail_cache_{0};

    // Consumer-owned cache line, kept apart to avoid false sharing.
    alignas(kCacheLine) std::atomic<std::size_t> tail_{0};
    std::size_t head_cache_{0};

    alignas(kCacheLine) std::array<T, Capacity> slots_{};
};

template <typename T, std::size_t Capacity>
class MutexRingBuffer {
    static_assert(Capacity >= 2, "capacity must be at least 2");
    static_assert((Capacity & (Capacity - 1)) == 0, "capacity must be a power of two");

public:
    MutexRingBuffer() = default;
    MutexRingBuffer(const MutexRingBuffer&) = delete;
    MutexRingBuffer& operator=(const MutexRingBuffer&) = delete;

    static constexpr std::size_t capacity() noexcept { return Capacity; }

    bool try_push(const T& value) {
        std::lock_guard<std::mutex> lock(mu_);
        if (head_ - tail_ == Capacity) {
            return false;
        }
        slots_[head_ & kMask] = value;
        ++head_;
        return true;
    }

    bool try_pop(T& out) {
        std::lock_guard<std::mutex> lock(mu_);
        if (head_ == tail_) {
            return false;
        }
        out = slots_[tail_ & kMask];
        ++tail_;
        return true;
    }

    std::size_t pop_bulk(T* out, std::size_t max_items) {
        std::lock_guard<std::mutex> lock(mu_);
        const std::size_t n = std::min(head_ - tail_, max_items);
        for (std::size_t i = 0; i < n; ++i) {
            out[i] = slots_[(tail_ + i) & kMask];
        }
        tail_ += n;
        return n;
    }

    std::size_t size_approx() const {
        std::lock_guard<std::mutex> lock(mu_);
        return head_ - tail_;
    }
    bool empty_approx() const { return size_approx() == 0; }

private:
    static constexpr std::size_t kMask = Capacity - 1;
    mutable std::mutex mu_;
    std::size_t head_{0};
    std::size_t tail_{0};
    std::array<T, Capacity> slots_{};
};

}  // namespace etg
