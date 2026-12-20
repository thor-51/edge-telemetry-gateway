// Proves the "no heap allocation on the hot path" claim instead of asserting
// it in a comment: global operator new is replaced with a counting version,
// and each test checks the counter does not move while the hot path runs.
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <memory>
#include <new>
#include <thread>

#include "etg/collector.hpp"
#include "etg/gateway.hpp"
#include "etg/protocol.hpp"
#include "etg/ring_buffer.hpp"
#include "etg/sensor.hpp"

namespace {
std::atomic<std::uint64_t> g_allocations{0};
}

void* operator new(std::size_t n) {
    g_allocations.fetch_add(1, std::memory_order_relaxed);
    if (void* p = std::malloc(n ? n : 1)) return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t n) {
    g_allocations.fetch_add(1, std::memory_order_relaxed);
    if (void* p = std::malloc(n ? n : 1)) return p;
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }

namespace {

using namespace std::chrono_literals;

TEST(NoAlloc, RingBufferPushPop) {
    auto ring = std::make_unique<etg::SpscRingBuffer<etg::proto::Reading, 1024>>();
    etg::proto::Reading r{};
    etg::proto::Reading out[64];
    const auto before = g_allocations.load();
    for (int round = 0; round < 1000; ++round) {
        for (int i = 0; i < 64; ++i) ASSERT_TRUE(ring->try_push(r));
        ASSERT_EQ(ring->pop_bulk(out, 64), 64u);
    }
    EXPECT_EQ(g_allocations.load(), before);
}

TEST(NoAlloc, SensorEncodeDecodeAndStreamDecode) {
    etg::SensorBank bank(6, 1);
    auto decoded = std::make_unique<etg::proto::DecodedFrame>();
    auto stream = std::make_unique<etg::proto::StreamDecoder>();
    std::array<etg::proto::Reading, etg::proto::kMaxRecords> batch{};
    std::array<std::uint8_t, etg::proto::kMaxFrameSize> frame{};
    etg::proto::FrameHeader h;

    const auto before = g_allocations.load();
    for (std::uint32_t seq = 0; seq < 2000; ++seq) {
        for (auto& r : batch) r = bank.next(seq);
        h.seq = seq;
        const std::size_t n = etg::proto::encode_frame(h, batch.data(), batch.size(), frame.data(), frame.size());
        ASSERT_EQ(etg::proto::decode_frame(frame.data(), n, *decoded), etg::proto::DecodeStatus::Ok);
        ASSERT_EQ(stream->feed(frame.data(), n), n);
        ASSERT_EQ(stream->next(*decoded), etg::proto::DecodeStatus::Ok);
    }
    EXPECT_EQ(g_allocations.load(), before);
}

// The whole pipeline: producer thread, ring, sender thread, UDP socket, and
// a collector thread on the receiving end. After warm-up, nothing in the
// process (gateway or collector) allocates.
TEST(NoAlloc, SteadyStateGatewayPipeline) {
    etg::CollectorConfig ccfg;
    ccfg.proto = etg::Proto::Udp;
    ccfg.port = 0;
    etg::Collector collector(ccfg);
    ASSERT_TRUE(collector.open());
    std::atomic<bool> stop{false};
    std::thread col_thread([&] { collector.run(stop); });

    etg::GatewayConfig cfg;
    cfg.proto = etg::Proto::Udp;
    cfg.port = collector.port();
    cfg.rate_hz = 50000;
    cfg.heartbeat_ms = 0;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();

    // Warm-up: threads start, the socket connects, the collector registers
    // this (device, session) in its map.
    const auto warm_deadline = std::chrono::steady_clock::now() + 5s;
    while (collector.stats().records < 1000 && std::chrono::steady_clock::now() < warm_deadline) {
        std::this_thread::sleep_for(10ms);
    }
    const auto records_before = collector.stats().records;
    ASSERT_GE(records_before, 1000u);

    const auto before = g_allocations.load();
    std::this_thread::sleep_for(500ms);
    const auto after = g_allocations.load();
    const auto records_after = collector.stats().records;

    gw->stop();
    stop = true;
    col_thread.join();

    EXPECT_GT(records_after - records_before, 5000u) << "pipeline was not actually running";
    EXPECT_EQ(after - before, 0u) << "heap allocations during steady state";
}

}  // namespace
