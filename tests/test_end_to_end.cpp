// Integration tests: a real Gateway and a real Collector talking over
// loopback sockets, including fault injection, reconnects and backpressure.
#include <gtest/gtest.h>

#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

#include "e2e_helpers.hpp"
#include "etg/collector.hpp"
#include "etg/gateway.hpp"

namespace {

using namespace std::chrono_literals;
using namespace etg_test;

TEST(EndToEnd, TcpDeliversEveryRecordExactlyOnce) {
    RunningCollector col(etg::Proto::Tcp);
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.rate_hz = 0;  // as fast as possible
    cfg.max_readings = 50000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    ASSERT_TRUE(col.wait_records(50000));
    const auto c = col.stats();
    const auto g = gw->stats();
    EXPECT_EQ(g.produced, 50000u);
    EXPECT_EQ(g.dropped_overflow, 0u);
    EXPECT_EQ(g.records_sent, 50000u);
    EXPECT_EQ(c.records, 50000u);
    EXPECT_EQ(c.frames_ok, g.frames_sent);
    EXPECT_EQ(c.missing_frames, 0u);
    EXPECT_EQ(c.duplicate_frames, 0u);
    EXPECT_EQ(c.crc_errors, 0u);
    EXPECT_EQ(c.header_errors, 0u);
    EXPECT_EQ(c.latency.count, 50000u);
    // ACKs flowed and released frames; nothing needed resending.
    EXPECT_GT(c.acks_sent, 0u);
    EXPECT_GT(g.acks_received, 0u);
    EXPECT_EQ(g.frames_retransmitted, 0u);
    EXPECT_EQ(g.ack_timeouts, 0u);
}

TEST(EndToEnd, UdpDeliversAllRecordsWithoutFaults) {
    RunningCollector col(etg::Proto::Udp);
    auto cfg = base_config(etg::Proto::Udp, col.port());
    cfg.rate_hz = 20000;
    cfg.max_readings = 10000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    ASSERT_TRUE(col.wait_records(10000));
    EXPECT_EQ(col.stats().missing_frames, 0u);
}

TEST(EndToEnd, UdpInjectedDropsShowUpAsSequenceGaps) {
    RunningCollector col(etg::Proto::Udp);
    auto cfg = base_config(etg::Proto::Udp, col.port());
    cfg.rate_hz = 20000;
    cfg.max_readings = 10000;
    cfg.batch_size = 16;
    cfg.inject_drop_rate = 0.10;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    const auto g = gw->stats();
    ASSERT_GT(g.injected_drops, 0u);
    const std::uint64_t expected = g.produced - g.injected_drop_records;
    ASSERT_TRUE(col.wait_records(expected));
    std::this_thread::sleep_for(50ms);  // nothing extra should arrive
    const auto c = col.stats();
    EXPECT_EQ(c.records, expected);
    // A dropped frame at the very end of the stream is invisible to the
    // collector (no later seq reveals it), hence <=.
    EXPECT_LE(c.missing_frames, g.injected_drops);
    EXPECT_GE(c.missing_frames + 1, g.injected_drops);
}

TEST(EndToEnd, UdpCorruptFramesAreRejectedByCrc) {
    RunningCollector col(etg::Proto::Udp);
    auto cfg = base_config(etg::Proto::Udp, col.port());
    cfg.rate_hz = 20000;
    cfg.max_readings = 10000;
    cfg.batch_size = 16;
    cfg.inject_corrupt_rate = 0.10;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    const auto g = gw->stats();
    ASSERT_GT(g.injected_corruptions, 0u);
    const std::uint64_t expected = g.produced - g.injected_corrupt_records;
    ASSERT_TRUE(col.wait_records(expected));
    ASSERT_TRUE(wait_until([&] { return col.stats().crc_errors >= g.injected_corruptions; }, 2000ms));
    const auto c = col.stats();
    EXPECT_EQ(c.crc_errors, g.injected_corruptions);
    EXPECT_EQ(c.records, expected);
}

TEST(EndToEnd, TcpCorruptFramesAreRecoveredByNack) {
    RunningCollector col(etg::Proto::Tcp);
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.rate_hz = 0;
    cfg.max_readings = 20000;
    cfg.batch_size = 32;
    cfg.inject_corrupt_rate = 0.05;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    const auto g = gw->stats();
    ASSERT_GT(g.injected_corruptions, 0u);
    ASSERT_TRUE(col.wait_records(20000));
    std::this_thread::sleep_for(50ms);
    const auto c = col.stats();
    // Every corrupted frame is rejected by the CRC, the gap is NACKed, and
    // the gateway resends that one frame intact: nothing is lost, nothing
    // is counted twice.
    EXPECT_EQ(c.records, 20000u);
    EXPECT_EQ(c.missing_frames, 0u);
    EXPECT_GE(c.crc_errors, g.injected_corruptions);
    EXPECT_GT(c.nacks_sent, 0u);
    EXPECT_GT(g.nack_resends, 0u);
    EXPECT_GT(c.gaps_filled, 0u);
    // Mid-stream corruption is repaired by NACK; only a corrupted final
    // frame (no later frame reveals the gap) falls back to the ACK timeout.
    EXPECT_LE(g.ack_timeouts, 1u);
    RecordProperty("corrupted", std::to_string(g.injected_corruptions));
    RecordProperty("nack_resends", std::to_string(g.nack_resends));
}

TEST(EndToEnd, NoAckModeStillSkipsCorruptFrames) {
    // A gateway running --no-ack ignores NACKs, so corrupted frames stay
    // lost; the collector must count them and must not grow without bound
    // waiting for resends that never come. A small max_ahead makes the
    // collector give up on gaps many times during the run.
    RunningCollector col(etg::Proto::Tcp, 0, 256);
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.ack = false;
    cfg.rate_hz = 0;
    cfg.max_readings = 40000;
    cfg.batch_size = 16;  // 2,500 frames: far past the 256-frame limit
    cfg.inject_corrupt_rate = 0.05;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    const auto g = gw->stats();
    ASSERT_GT(g.injected_corruptions, 0u);
    const std::uint64_t expected = g.produced - g.injected_corrupt_records;
    ASSERT_TRUE(col.wait_records(expected));
    std::this_thread::sleep_for(50ms);
    const auto c = col.stats();
    EXPECT_EQ(c.records, expected);
    // Each corrupted frame is a gap, except a corrupted final frame.
    EXPECT_LE(c.missing_frames, g.injected_corruptions);
    EXPECT_GE(c.missing_frames + 1, g.injected_corruptions);
    EXPECT_EQ(g.nack_resends, 0u);
}

TEST(EndToEnd, CorruptedFinalFrameIsRecoveredByRetransmit) {
    // Regression: the last frame of a run is corrupted on the wire. No later
    // frame reveals the gap, so the collector never ACKs it; the ACK timeout
    // must trigger a retransmit of the gateway's intact copy. (Fault
    // injection used to corrupt the stored copy, so every resend failed the
    // CRC too and the gateway never finished.)
    RunningCollector col(etg::Proto::Tcp);
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.rate_hz = 0;
    cfg.max_readings = etg::proto::kMaxRecords;  // exactly one frame
    cfg.inject_corrupt_rate = 1.0;
    cfg.ack_timeout_ms = 200;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    // This test failed once in ~80 runs under QEMU and could not be
    // reproduced, so every assertion reports the full state if it fails.
    auto state = [&] {
        const auto g = gw->stats();
        const auto c = col.stats();
        return "gateway: produced=" + std::to_string(g.produced) + " frames_sent=" + std::to_string(g.frames_sent) +
               " injected_corruptions=" + std::to_string(g.injected_corruptions) +
               " ack_timeouts=" + std::to_string(g.ack_timeouts) +
               " retransmitted=" + std::to_string(g.frames_retransmitted) +
               " nack_resends=" + std::to_string(g.nack_resends) + " connects=" + std::to_string(g.connects) +
               " | collector: records=" + std::to_string(c.records) + " frames_ok=" + std::to_string(c.frames_ok) +
               " crc_errors=" + std::to_string(c.crc_errors) + " header_errors=" + std::to_string(c.header_errors) +
               " missing=" + std::to_string(c.missing_frames) + " dups=" + std::to_string(c.duplicate_frames);
    };
    ASSERT_TRUE(col.wait_records(etg::proto::kMaxRecords, 5000ms)) << state();
    const auto g = gw->stats();
    const auto c = col.stats();
    EXPECT_EQ(g.injected_corruptions, 1u) << state();
    EXPECT_GE(g.ack_timeouts, 1u) << state();
    EXPECT_GE(g.frames_retransmitted, 1u) << state();
    EXPECT_GE(c.crc_errors, 1u) << state();
    EXPECT_EQ(c.records, etg::proto::kMaxRecords) << state();
}

TEST(EndToEnd, TcpReconnectsWhenCollectorComesUpLate) {
    const std::uint16_t port = unused_port();
    auto cfg = base_config(etg::Proto::Tcp, port);
    cfg.rate_hz = 10000;
    cfg.max_readings = 5000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();

    std::this_thread::sleep_for(300ms);  // gateway is retrying with backoff
    EXPECT_EQ(gw->stats().connects, 0u);
    EXPECT_EQ(gw->stats().frames_sent, 0u);

    RunningCollector col(etg::Proto::Tcp, port);
    ASSERT_TRUE(col.wait_records(5000));
    ASSERT_TRUE(wait_until([&] { return gw->finished(); }, 5000ms));
    gw->stop();
    const auto c = col.stats();
    EXPECT_EQ(c.records, 5000u);
    EXPECT_EQ(c.missing_frames, 0u);
    EXPECT_EQ(gw->stats().connects, 1u);
}

TEST(EndToEnd, TcpWithAcksLosesNothingWhenCollectorRestartsMidStream) {
    auto first = std::make_unique<RunningCollector>(etg::Proto::Tcp);
    const std::uint16_t port = first->port();
    auto cfg = base_config(etg::Proto::Tcp, port);
    cfg.rate_hz = 20000;
    cfg.max_readings = 30000;  // ~1.5 s
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();

    ASSERT_TRUE(first->wait_records(2000));
    first->shutdown();  // closes the listener and the live connection
    const auto a = first->stats();
    first.reset();
    std::this_thread::sleep_for(150ms);

    RunningCollector second(etg::Proto::Tcp, port);
    ASSERT_TRUE(wait_until([&] { return gw->finished(); }, 10000ms));
    gw->stop();
    std::this_thread::sleep_for(100ms);
    const auto b = second.stats();
    const auto g = gw->stats();

    EXPECT_GE(g.reconnects, 1u);
    EXPECT_GT(b.records, 0u);
    EXPECT_EQ(b.crc_errors, 0u);
    // With ACKs nothing is lost: every frame the first collector did not
    // acknowledge stayed in the gateway's window and was resent to the
    // second. Frames the first one received but had not yet ACKed reach both
    // (at-least-once), bounded by the window size.
    EXPECT_GE(a.records + b.records, g.produced);
    EXPECT_LE(a.records + b.records, g.produced + etg::kRetransmitFrames * etg::proto::kMaxRecords);
    // The second collector sees the session for the first time; frames
    // before its first one were all delivered to (and ACKed by) the first.
    EXPECT_LE(b.missing_frames, a.frames_ok);
    RecordProperty("frames_retransmitted", std::to_string(g.frames_retransmitted));
}

// A TCP server that reads everything and never sends an ACK: the shape of
// a collector that is alive at the TCP level but stuck at the application
// level.
class SilentServer {
public:
    // hang_up: close every connection as soon as it's accepted, like a peer
    // that refuses the gateway (a TLS collector seeing plaintext, say).
    explicit SilentServer(bool hang_up = false) : listen_(::socket(AF_INET, SOCK_STREAM, 0)), hang_up_(hang_up) {
        int one = 1;
        ::setsockopt(listen_.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(listen_.get(), reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 ||
            ::listen(listen_.get(), 8) != 0) {
            throw std::runtime_error("silent server bind/listen");
        }
        socklen_t len = sizeof addr;
        ::getsockname(listen_.get(), reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);
        thread_ = std::thread([this] { serve(); });
    }
    ~SilentServer() {
        stop_ = true;
        thread_.join();
    }
    std::uint16_t port() const { return port_; }
    int accepted() const { return accepted_.load(); }

private:
    void serve() {
        std::vector<etg::Socket> clients;
        std::vector<pollfd> pfds;
        char buf[65536];
        while (!stop_) {
            pfds.clear();
            pfds.push_back({listen_.get(), POLLIN, 0});
            for (const auto& c : clients) pfds.push_back({c.get(), POLLIN, 0});
            if (::poll(pfds.data(), pfds.size(), 20) <= 0) continue;
            if (pfds[0].revents & POLLIN) {
                etg::Socket s(::accept(listen_.get(), nullptr, nullptr));
                if (s.valid()) {
                    ++accepted_;
                    if (!hang_up_) clients.push_back(std::move(s));  // else closed right here
                }
            }
            for (std::size_t i = 1; i < pfds.size(); ++i) {
                if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                    if (::recv(pfds[i].fd, buf, sizeof buf, 0) <= 0) clients[i - 1].reset();
                }
            }
        }
    }

    etg::Socket listen_;
    bool hang_up_ = false;
    std::uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> accepted_{0};
    std::thread thread_;
};

TEST(EndToEnd, PeerThatKeepsHangingUpGetsBackoffNotAReconnectStorm) {
    // A peer that accepts and immediately closes never acknowledges
    // anything, so the gateway must back off (20, 40, 80, 160 ms, then
    // 200 ms here: about 13 attempts in 2 s), not reconnect as fast as it
    // can. Sends succeeding into the local socket buffer prove nothing.
    SilentServer peer(/*hang_up=*/true);
    auto cfg = base_config(etg::Proto::Tcp, peer.port());
    cfg.rate_hz = 1000;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();
    std::this_thread::sleep_for(2s);
    gw->stop(0);
    RecordProperty("connections", std::to_string(peer.accepted()));
    EXPECT_GE(peer.accepted(), 5) << "it should keep retrying";
    EXPECT_LE(peer.accepted(), 25) << "reconnect storm: " << peer.accepted() << " connections in 2 s";
}

TEST(EndToEnd, NoAckModeStillWorksWithAckingCollector) {
    // --no-ack: the gateway ignores ACKs; the graceful close must still let
    // the collector read the whole stream.
    RunningCollector col(etg::Proto::Tcp);
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.ack = false;
    cfg.rate_hz = 0;
    cfg.max_readings = 50000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    ASSERT_TRUE(col.wait_records(50000));
    EXPECT_EQ(col.stats().missing_frames, 0u);
}

TEST(EndToEnd, ConfiguredWindowSizeBoundsFramesInFlight) {
    // Against a server that never ACKs, exactly one window's worth of frames
    // goes out before sending pauses: whatever size was configured.
    for (std::size_t window : {1u, 16u, 200u}) {
        SilentServer server;
        auto cfg = base_config(etg::Proto::Tcp, server.port());
        cfg.window_frames = window;
        cfg.ack_timeout_ms = 60000;  // no resends during the check
        cfg.rate_hz = 0;
        cfg.overflow = etg::OverflowPolicy::Block;
        auto gw = std::make_unique<etg::Gateway>(cfg);
        EXPECT_EQ(gw->config().window_frames, window);
        gw->start();
        ASSERT_TRUE(wait_until([&] { return gw->stats().window_full_stalls >= 1; }, 10000ms)) << window;
        std::this_thread::sleep_for(100ms);
        EXPECT_EQ(gw->stats().frames_sent, window) << "window " << window;
        gw->stop(0);
    }
}

TEST(EndToEnd, AckTimeoutReconnectsAndResendsUnackedFrames) {
    SilentServer server;
    auto cfg = base_config(etg::Proto::Tcp, server.port());
    cfg.ack = true;
    cfg.ack_timeout_ms = 200;
    cfg.rate_hz = 0;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();

    ASSERT_TRUE(wait_until([&] { return gw->stats().frames_retransmitted >= etg::kRetransmitFrames; }, 10000ms));
    gw->stop(0);
    const auto g = gw->stats();
    // Without ACKs the window fills after 64 frames and sending pauses...
    EXPECT_EQ(g.frames_sent, etg::kRetransmitFrames);
    EXPECT_GE(g.window_full_stalls, 1u);
    // ...then no ACK progress for 200 ms counts as a dead link: reconnect
    // and resend the whole window.
    EXPECT_GE(g.ack_timeouts, 1u);
    EXPECT_GE(g.reconnects, 1u);
    EXPECT_GE(server.accepted(), 2);
    EXPECT_EQ(g.acks_received, 0u);
}

TEST(EndToEnd, BackpressureDropsNewestWhenLinkIsDown) {
    auto cfg = base_config(etg::Proto::Tcp, unused_port());
    cfg.rate_hz = 0;
    cfg.overflow = etg::OverflowPolicy::DropNewest;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();
    ASSERT_TRUE(wait_until([&] { return gw->stats().dropped_overflow > 0; }, 5000ms));
    gw->stop(0);
    const auto g = gw->stats();
    EXPECT_EQ(g.frames_sent, 0u);
    EXPECT_GT(g.dropped_overflow, 0u);
    // Everything not dropped is still waiting in the ring (or the sender's
    // pending batch) for the link to come back.
    EXPECT_LE(g.produced - g.dropped_overflow, etg::kRingCapacity + etg::proto::kMaxRecords);
}

TEST(EndToEnd, BackpressureBlocksProducerWhenLinkIsDown) {
    auto cfg = base_config(etg::Proto::Tcp, unused_port());
    cfg.rate_hz = 0;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();
    std::this_thread::sleep_for(300ms);
    const auto g = gw->stats();
    gw->stop(0);
    EXPECT_EQ(g.dropped_overflow, 0u);
    // Producer stalls once the ring and the sender's one pending batch are full.
    EXPECT_LE(g.produced, etg::kRingCapacity + etg::proto::kMaxRecords);
    EXPECT_GE(g.produced, etg::kRingCapacity);
}

}  // namespace
