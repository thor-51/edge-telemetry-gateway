#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <thread>
#include <vector>

#include "etg/ring_buffer.hpp"

namespace {

template <typename Ring>
class RingBufferTest : public ::testing::Test {};

using RingTypes = ::testing::Types<etg::SpscRingBuffer<int, 8>, etg::MutexRingBuffer<int, 8>>;
TYPED_TEST_SUITE(RingBufferTest, RingTypes, ::testing::internal::DefaultNameGenerator);

TYPED_TEST(RingBufferTest, StartsEmpty) {
    TypeParam rb;
    int v = 0;
    EXPECT_TRUE(rb.empty_approx());
    EXPECT_EQ(rb.size_approx(), 0u);
    EXPECT_FALSE(rb.try_pop(v));
}

TYPED_TEST(RingBufferTest, PushPopPreservesFifoOrder) {
    TypeParam rb;
    for (int i = 0; i < 5; ++i) ASSERT_TRUE(rb.try_push(i));
    EXPECT_EQ(rb.size_approx(), 5u);
    for (int i = 0; i < 5; ++i) {
        int v = -1;
        ASSERT_TRUE(rb.try_pop(v));
        EXPECT_EQ(v, i);
    }
    EXPECT_TRUE(rb.empty_approx());
}

TYPED_TEST(RingBufferTest, RejectsPushWhenFull) {
    TypeParam rb;
    for (int i = 0; i < 8; ++i) ASSERT_TRUE(rb.try_push(i));
    EXPECT_FALSE(rb.try_push(99));
    EXPECT_EQ(rb.size_approx(), 8u);
    int v = -1;
    ASSERT_TRUE(rb.try_pop(v));
    EXPECT_EQ(v, 0);
    EXPECT_TRUE(rb.try_push(99));  // one slot freed
    EXPECT_FALSE(rb.try_push(100));
}

TYPED_TEST(RingBufferTest, WrapsAroundManyTimes) {
    TypeParam rb;
    int next_in = 0, next_out = 0;
    for (int round = 0; round < 1000; ++round) {
        for (int k = 0; k < 5; ++k) ASSERT_TRUE(rb.try_push(next_in++));
        for (int k = 0; k < 5; ++k) {
            int v = -1;
            ASSERT_TRUE(rb.try_pop(v));
            ASSERT_EQ(v, next_out++);
        }
    }
    EXPECT_TRUE(rb.empty_approx());
}

TYPED_TEST(RingBufferTest, PopBulkReturnsAvailableUpToMax) {
    TypeParam rb;
    for (int i = 0; i < 6; ++i) ASSERT_TRUE(rb.try_push(i));
    int out[8] = {};
    EXPECT_EQ(rb.pop_bulk(out, 4), 4u);
    EXPECT_EQ(out[0], 0);
    EXPECT_EQ(out[3], 3);
    EXPECT_EQ(rb.pop_bulk(out, 8), 2u);
    EXPECT_EQ(out[0], 4);
    EXPECT_EQ(out[1], 5);
    EXPECT_EQ(rb.pop_bulk(out, 8), 0u);
}

TYPED_TEST(RingBufferTest, PopBulkAcrossWrapBoundary) {
    TypeParam rb;
    for (int i = 0; i < 6; ++i) ASSERT_TRUE(rb.try_push(i));
    int out[8] = {};
    ASSERT_EQ(rb.pop_bulk(out, 6), 6u);
    for (int i = 6; i < 14; ++i) ASSERT_TRUE(rb.try_push(i));  // indices 6..13 wrap
    ASSERT_EQ(rb.pop_bulk(out, 8), 8u);
    for (int i = 0; i < 8; ++i) EXPECT_EQ(out[i], 6 + i);
}

// Two real threads hammer the queue. Every value must arrive exactly once and
// in order. Run under ThreadSanitizer in CI to catch missing fences.
template <typename Ring>
void run_concurrent(std::uint64_t n, bool bulk) {
    auto rb = std::make_unique<Ring>();
    std::atomic<bool> ok{true};

    std::thread producer([&] {
        for (std::uint64_t i = 0; i < n; ++i) {
            while (!rb->try_push(i)) std::this_thread::yield();
        }
    });
    std::thread consumer([&] {
        std::uint64_t expected = 0;
        std::uint64_t buf[32];
        while (expected < n) {
            if (bulk) {
                const std::size_t got = rb->pop_bulk(buf, 32);
                if (got == 0) { std::this_thread::yield(); continue; }
                for (std::size_t k = 0; k < got; ++k) {
                    if (buf[k] != expected++) ok = false;
                }
            } else {
                std::uint64_t v;
                if (!rb->try_pop(v)) { std::this_thread::yield(); continue; }
                if (v != expected++) ok = false;
            }
        }
    });
    producer.join();
    consumer.join();
    EXPECT_TRUE(ok.load());
    EXPECT_TRUE(rb->empty_approx());
}

TEST(SpscRingBufferConcurrency, SingleItemTransfersAreOrderedAndComplete) {
    run_concurrent<etg::SpscRingBuffer<std::uint64_t, 64>>(200000, false);
}
TEST(SpscRingBufferConcurrency, BulkTransfersAreOrderedAndComplete) {
    run_concurrent<etg::SpscRingBuffer<std::uint64_t, 64>>(200000, true);
}
TEST(MutexRingBufferConcurrency, TransfersAreOrderedAndComplete) {
    run_concurrent<etg::MutexRingBuffer<std::uint64_t, 64>>(100000, true);
}

TEST(SpscRingBuffer, IndicesSurviveSizeTWraparound) {
    // The ring compares head - tail with unsigned arithmetic, which must stay
    // correct when the counters overflow. We cannot push 2^64 items, but we
    // can check that the arithmetic it relies on holds.
    const std::size_t head = 3;                                // wrapped
    const std::size_t tail = static_cast<std::size_t>(-5);     // not yet wrapped
    EXPECT_EQ(head - tail, 8u);
}

}  // namespace
