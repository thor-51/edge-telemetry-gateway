// Proves the "no heap allocation on the hot path" claim instead of asserting
// it in a comment: global operator new is replaced with a counting version,
// and each test checks the counter does not move while the hot path runs.
#include <gtest/gtest.h>

#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <new>
#include <string>
#include <thread>
#include <vector>

#include "etg/collector.hpp"
#include "etg/event_loop.hpp"
#include "etg/gateway.hpp"
#include "etg/protocol.hpp"
#include "etg/ring_buffer.hpp"
#include "etg/sensor.hpp"

#if ETG_HAVE_TLS
#include <openssl/crypto.h>

#include "e2e_helpers.hpp"
#include "tls_helpers.hpp"
#endif

namespace {
std::atomic<std::uint64_t> g_allocations{0};          // operator new: our code, the STL, gtest
std::atomic<std::uint64_t> g_openssl_allocations{0};  // OpenSSL's malloc hook (TLS only)
std::atomic<std::uint64_t> g_openssl_max_size{0};
}

#if ETG_HAVE_TLS
// OpenSSL allocates with malloc through its own hooks, not operator new, so
// count those separately. This must run before OpenSSL's first allocation,
// hence a static initializer.
namespace {
void note_openssl_alloc(std::size_t n) {
    g_openssl_allocations.fetch_add(1, std::memory_order_relaxed);
    std::uint64_t prev = g_openssl_max_size.load(std::memory_order_relaxed);
    while (n > prev && !g_openssl_max_size.compare_exchange_weak(prev, n)) {
    }
}
void* counting_malloc(std::size_t n, const char*, int) {
    note_openssl_alloc(n);
    return std::malloc(n);
}
void* counting_realloc(void* p, std::size_t n, const char*, int) {
    note_openssl_alloc(n);
    return std::realloc(p, n);
}
void plain_free(void* p, const char*, int) { std::free(p); }
const bool g_openssl_hooked = CRYPTO_set_mem_functions(counting_malloc, counting_realloc, plain_free) == 1;
}  // namespace
#endif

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
// GCC (13) can inline these replacements into callers and then warn that
// free() is paired with operator new. Here that pairing is the point: every
// replaced new mallocs and every replaced delete frees.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif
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
// The collector waits on its Poller once per loop round, so wait() must not
// allocate on any backend. Half the sockets are also watched for writing, so
// kqueue returns two kevents for them and has to merge them.
TEST(NoAlloc, PollerWaitDoesNotAllocate) {
    for (const auto backend : etg::Poller::available()) {
        SCOPED_TRACE(etg::Poller::name(backend));
        auto poller = etg::Poller::create(backend);
        ASSERT_NE(poller, nullptr);
        std::vector<int> fds;
        for (int i = 0; i < 64; ++i) {
            int sv[2];
            ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
            ASSERT_EQ(::write(sv[0], "x", 1), 1);  // stays readable: level-triggered
            ASSERT_TRUE(poller->add(sv[1], static_cast<std::uint64_t>(i), i % 2 == 0));
            fds.push_back(sv[0]);
            fds.push_back(sv[1]);
        }
        std::vector<etg::Poller::Event> events;
        events.reserve(64);
        ASSERT_EQ(poller->wait(events, 1000), 64);  // warm-up
        const auto before = g_allocations.load();
        std::size_t both = 0;
        for (int round = 0; round < 1000; ++round) {
            ASSERT_EQ(poller->wait(events, 1000), 64);
            for (const auto& e : events) both += e.readable && e.writable ? 1 : 0;
        }
        EXPECT_EQ(g_allocations.load() - before, 0u) << "operator new in Poller::wait";
        EXPECT_EQ(both, 1000u * 32);
        for (const int fd : fds) ::close(fd);
    }
}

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

#if ETG_HAVE_TLS
// The same over TCP with mutual TLS: encryption, ACKs coming back, and the
// collector decrypting.
//
// Our code still allocates nothing. OpenSSL 3 does: for each TLS record it
// allocates and frees small bookkeeping blocks (40 bytes, from the WPACKET
// helpers in crypto/packet.c on OpenSSL 3.0). That is pinned down here, per
// record and by size, so growth in either shows up.
TEST(NoAlloc, SteadyStateTlsPipeline) {
    ASSERT_TRUE(g_openssl_hooked) << "OpenSSL allocated before its allocator could be hooked";
    etg_test::TestPki pki;
    etg::CollectorConfig ccfg;
    ccfg.proto = etg::Proto::Tcp;
    ccfg.port = 0;
    std::string err;
    ccfg.tls = etg::tls::Context::create(etg::tls::Context::Role::Server, pki.collector(), &err);
    ASSERT_TRUE(ccfg.tls) << err;
    etg::Collector collector(ccfg);
    ASSERT_TRUE(collector.open());
    std::atomic<bool> stop{false};
    std::thread col_thread([&] { collector.run(stop); });

    etg::GatewayConfig cfg;
    cfg.proto = etg::Proto::Tcp;
    cfg.port = collector.port();
    cfg.device_id = 3;
    cfg.rate_hz = 50000;
    cfg.heartbeat_ms = 0;
    cfg.tls = etg::tls::Context::create(etg::tls::Context::Role::Client, pki.device(3), &err);
    ASSERT_TRUE(cfg.tls) << err;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();

    // Warm-up covers the handshake (which allocates: certificates, keys,
    // record buffers) and the collector's first frames.
    const auto warm_deadline = std::chrono::steady_clock::now() + 5s;
    while (collector.stats().records < 5000 && std::chrono::steady_clock::now() < warm_deadline) {
        std::this_thread::sleep_for(10ms);
    }
    ASSERT_GE(collector.stats().records, 5000u);

    const auto c0 = collector.stats();
    const auto g0 = gw->stats();
    const auto news_before = g_allocations.load();
    const auto ssl_before = g_openssl_allocations.load();
    g_openssl_max_size = 0;
    std::this_thread::sleep_for(500ms);
    const auto news = g_allocations.load() - news_before;
    const auto ssl_allocs = g_openssl_allocations.load() - ssl_before;
    const auto c1 = collector.stats();
    const auto g1 = gw->stats();

    gw->stop();
    stop = true;
    col_thread.join();

    // TLS records in the window: one per data frame (gateway -> collector)
    // and one per ACK (collector -> gateway), each written once and read once.
    const auto records = (g1.frames_sent - g0.frames_sent) + (c1.acks_sent - c0.acks_sent);
    EXPECT_GT(c1.records - c0.records, 5000u) << "pipeline was not actually running";
    EXPECT_EQ(g1.tls_handshakes, 1u);
    EXPECT_EQ(news, 0u) << "operator new during steady state (gateway or collector code)";
    const double per_record = static_cast<double>(ssl_allocs) / static_cast<double>(records);
    // Measured: exactly 4.00 per record (2 per write, 2 per read) on
    // OpenSSL 3.0.13. The bound leaves room for other 3.x versions; what
    // matters is a small, fixed cost per record that never grows.
    EXPECT_LE(per_record, 8.0) << ssl_allocs << " OpenSSL allocations for " << records << " TLS records";
    EXPECT_LE(g_openssl_max_size.load(), 64u) << "OpenSSL allocated something large per record";
    RecordProperty("openssl_allocs_per_record", std::to_string(per_record));
    std::printf("TLS steady state: %llu TLS records, %llu OpenSSL allocations (%.2f per record, max %llu bytes), "
                "%llu operator new\n",
                static_cast<unsigned long long>(records), static_cast<unsigned long long>(ssl_allocs), per_record,
                static_cast<unsigned long long>(g_openssl_max_size.load()), static_cast<unsigned long long>(news));
}

// Authenticated UDP: the gateway signs every datagram and the collector
// verifies it, each with a reused HMAC-SHA256 context. Our code allocates
// nothing; OpenSSL 3.0's EVP_MAC re-initialisation allocates a little per
// message (measured), which is pinned per frame and by size.
TEST(NoAlloc, SteadyStateAuthenticatedUdpPipeline) {
    ASSERT_TRUE(g_openssl_hooked) << "OpenSSL allocated before its allocator could be hooked";
    etg::udp_auth::Key key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(i);
    etg::CollectorConfig ccfg;
    ccfg.proto = etg::Proto::Udp;
    ccfg.port = 0;
    ccfg.udp_keys = {{3, key}};
    etg::Collector collector(ccfg);
    ASSERT_TRUE(collector.open());
    std::atomic<bool> stop{false};
    std::thread col_thread([&] { collector.run(stop); });

    etg::GatewayConfig cfg;
    cfg.proto = etg::Proto::Udp;
    cfg.port = collector.port();
    cfg.device_id = 3;
    cfg.rate_hz = 50000;
    cfg.heartbeat_ms = 0;
    cfg.udp_auth = true;
    cfg.udp_key = key;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();

    const auto warm_deadline = std::chrono::steady_clock::now() + 5s;
    while (collector.stats().records < 1000 && std::chrono::steady_clock::now() < warm_deadline) {
        std::this_thread::sleep_for(10ms);
    }
    ASSERT_GE(collector.stats().records, 1000u);

    const auto frames_before = gw->stats().frames_sent;
    const auto news_before = g_allocations.load();
    const auto ssl_before = g_openssl_allocations.load();
    g_openssl_max_size = 0;
    std::this_thread::sleep_for(500ms);
    const auto news = g_allocations.load() - news_before;
    const auto ssl_allocs = g_openssl_allocations.load() - ssl_before;
    const auto frames = gw->stats().frames_sent - frames_before;
    const auto c = collector.stats();

    gw->stop();
    stop = true;
    col_thread.join();

    EXPECT_GT(frames, 50u) << "pipeline was not actually running";
    EXPECT_EQ(c.udp_auth_failures, 0u);
    EXPECT_EQ(news, 0u) << "operator new during steady state (gateway or collector code)";
    // Each frame is signed once and verified once. Measured on OpenSSL
    // 3.0.13: 2 allocations per HMAC, so 4 per frame.
    const double per_frame = static_cast<double>(ssl_allocs) / static_cast<double>(frames);
    EXPECT_LE(per_frame, 8.0) << ssl_allocs << " OpenSSL allocations for " << frames << " frames";
    EXPECT_LE(g_openssl_max_size.load(), 256u) << "OpenSSL allocated something large per frame";
    std::printf("UDP auth steady state: %llu frames, %llu OpenSSL allocations (%.2f per frame, max %llu bytes), "
                "%llu operator new\n",
                static_cast<unsigned long long>(frames), static_cast<unsigned long long>(ssl_allocs), per_frame,
                static_cast<unsigned long long>(g_openssl_max_size.load()), static_cast<unsigned long long>(news));
}
#endif

}  // namespace
