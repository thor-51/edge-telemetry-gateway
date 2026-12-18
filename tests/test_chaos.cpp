// The same gateway and collector, with a chaos proxy between them that
// delays, resets and drops traffic for real (see etg/chaos_proxy.hpp).
#include <gtest/gtest.h>

#include <memory>

#include "e2e_helpers.hpp"

namespace {

using namespace std::chrono_literals;
using namespace etg_test;

etg::ChaosConfig proxy_to(etg::Proto proto, std::uint16_t upstream_port) {
    etg::ChaosConfig c;
    c.proto = proto;
    c.upstream_port = upstream_port;
    return c;
}

TEST(Chaos, ProxyWithNoFaultsIsTransparentOverTcp) {
    RunningCollector col(etg::Proto::Tcp);
    RunningProxy proxy(proxy_to(etg::Proto::Tcp, col.port()));
    auto cfg = base_config(etg::Proto::Tcp, proxy.port());
    cfg.rate_hz = 0;
    cfg.max_readings = 50000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    ASSERT_TRUE(col.wait_records(50000));
    const auto c = col.stats();
    EXPECT_EQ(c.records, 50000u);
    EXPECT_EQ(c.missing_frames, 0u);
    EXPECT_EQ(c.duplicate_frames, 0u);
    EXPECT_EQ(c.crc_errors, 0u);
    EXPECT_EQ(gw->stats().reconnects, 0u);
    EXPECT_GT(gw->stats().acks_received, 0u);  // ACKs make it back through the proxy
    EXPECT_EQ(proxy.stats().connections, 1u);
    EXPECT_EQ(proxy.stats().resets, 0u);
}

TEST(Chaos, ProxyWithNoFaultsIsTransparentOverUdp) {
    RunningCollector col(etg::Proto::Udp);
    RunningProxy proxy(proxy_to(etg::Proto::Udp, col.port()));
    auto cfg = base_config(etg::Proto::Udp, proxy.port());
    cfg.rate_hz = 20000;
    cfg.max_readings = 10000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    ASSERT_TRUE(col.wait_records(10000));
    EXPECT_EQ(col.stats().missing_frames, 0u);
    EXPECT_EQ(proxy.stats().udp_dropped, 0u);
}

// Gateway -> proxy (resetting every ~200 ms) -> collector, at 50k records/s.
struct ResetRun {
    etg::GatewayStats gw;
    etg::CollectorStats col;
    etg::ChaosStats proxy;
};

ResetRun run_with_resets(bool ack) {
    RunningCollector col(etg::Proto::Tcp);
    auto pc = proxy_to(etg::Proto::Tcp, col.port());
    pc.reset_every_ms = 200;
    pc.seed = 7;
    RunningProxy proxy(pc);
    auto cfg = base_config(etg::Proto::Tcp, proxy.port());
    cfg.ack = ack;
    cfg.rate_hz = 50000;
    cfg.max_readings = 100000;  // ~2 s, so ~10 resets
    cfg.overflow = etg::OverflowPolicy::Block;
    cfg.backoff_initial_ms = 10;
    cfg.backoff_max_ms = 50;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    std::this_thread::sleep_for(200ms);  // let the last bytes through
    return {gw->stats(), col.stats(), proxy.stats()};
}

TEST(Chaos, AcksDeliverEveryRecordExactlyOnceDespiteRepeatedResets) {
    const ResetRun r = run_with_resets(true);
    ASSERT_GE(r.proxy.resets, 3u) << "the proxy should have aborted several connections";
    EXPECT_GE(r.gw.reconnects, 3u);
    // Each abort kills data in flight; the gateway resends whatever was not
    // ACKed on the new connection, and the collector drops the duplicates.
    EXPECT_EQ(r.col.records, 100000u);
    EXPECT_EQ(r.col.missing_frames, 0u);
    EXPECT_GT(r.gw.frames_retransmitted, 0u);
    RecordProperty("resets", std::to_string(r.proxy.resets));
    RecordProperty("frames_retransmitted", std::to_string(r.gw.frames_retransmitted));
    RecordProperty("duplicates_dropped", std::to_string(r.col.duplicate_frames));
}

TEST(Chaos, ResetsAndCorruptionTogetherStillDeliverEveryRecordOnce) {
    // Both failure modes at once: connections aborted every ~200 ms
    // (recovered by the retransmit window) and 3% of frames corrupted on
    // the wire (recovered by NACKs).
    RunningCollector col(etg::Proto::Tcp);
    auto pc = proxy_to(etg::Proto::Tcp, col.port());
    pc.reset_every_ms = 200;
    pc.seed = 11;
    RunningProxy proxy(pc);
    auto cfg = base_config(etg::Proto::Tcp, proxy.port());
    cfg.rate_hz = 50000;
    cfg.max_readings = 100000;
    cfg.inject_corrupt_rate = 0.03;
    cfg.overflow = etg::OverflowPolicy::Block;
    cfg.backoff_initial_ms = 10;
    cfg.backoff_max_ms = 50;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    std::this_thread::sleep_for(200ms);

    const auto g = gw->stats();
    const auto c = col.stats();
    ASSERT_GE(proxy.stats().resets, 3u);
    ASSERT_GT(g.injected_corruptions, 0u);
    EXPECT_EQ(c.records, 100000u);
    EXPECT_EQ(c.missing_frames, 0u);
    EXPECT_GT(g.nack_resends + g.frames_retransmitted, 0u);
    RecordProperty("resets", std::to_string(proxy.stats().resets));
    RecordProperty("corrupted", std::to_string(g.injected_corruptions));
    RecordProperty("nack_resends", std::to_string(g.nack_resends));
    RecordProperty("window_resends", std::to_string(g.frames_retransmitted));
}

TEST(Chaos, WithoutAcksResetsLoseData) {
    const ResetRun r = run_with_resets(false);
    ASSERT_GE(r.proxy.resets, 3u);
    // Same faults, no ACKs: frames in flight at each abort are gone, and the
    // collector can only count them.
    EXPECT_LT(r.col.records, 100000u);
    EXPECT_GT(r.col.missing_frames, 0u);
    RecordProperty("records_lost", std::to_string(100000 - r.col.records));
}

TEST(Chaos, UdpLossOnThePathShowsUpAsSequenceGaps) {
    RunningCollector col(etg::Proto::Udp);
    auto pc = proxy_to(etg::Proto::Udp, col.port());
    pc.udp_drop_rate = 0.10;
    RunningProxy proxy(pc);
    auto cfg = base_config(etg::Proto::Udp, proxy.port());
    cfg.rate_hz = 20000;
    cfg.max_readings = 10000;
    cfg.batch_size = 16;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    std::this_thread::sleep_for(200ms);

    const auto p = proxy.stats();
    const auto c = col.stats();
    ASSERT_GT(p.udp_dropped, 0u);
    // Every datagram dropped on the path is a gap the collector sees, except
    // drops at the very end of the stream, which no later seq reveals.
    EXPECT_LE(c.missing_frames, p.udp_dropped);
    EXPECT_GE(c.missing_frames + 2, p.udp_dropped);
    EXPECT_EQ(c.frames_ok, p.udp_forwarded);
    EXPECT_LT(c.records, gw->stats().records_sent);
}

TEST(Chaos, RetransmitWindowCapsThroughputAtOneWindowPerRoundTrip) {
    // With 25 ms added each way, a round trip takes at least 50 ms. The
    // gateway may have at most one window (64 frames x 64 records) unACKed,
    // so it cannot send more than 4,096 records per 50 ms, however fast
    // the producer is: the bandwidth-delay product, enforced by the window.
    RunningCollector col(etg::Proto::Tcp);
    auto pc = proxy_to(etg::Proto::Tcp, col.port());
    pc.delay_ms = 25;
    RunningProxy proxy(pc);
    auto cfg = base_config(etg::Proto::Tcp, proxy.port());
    cfg.rate_hz = 0;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);

    const auto t0 = std::chrono::steady_clock::now();
    gw->start();
    std::this_thread::sleep_for(1500ms);
    const auto g = gw->stats();
    const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    gw->stop(0);

    const double window_records = static_cast<double>(etg::kRetransmitFrames * etg::proto::kMaxRecords);
    const double max_records = window_records * (elapsed / 0.050 + 1.0);  // +1: the first window is free
    EXPECT_LE(static_cast<double>(g.records_sent), max_records);
    EXPECT_GT(g.window_full_stalls, 0u) << "the window, not the producer, should be the limit";
    EXPECT_EQ(g.ack_timeouts, 0u);
    EXPECT_GT(g.records_sent, 0u);
    RecordProperty("records_per_s", std::to_string(static_cast<long long>(g.records_sent / elapsed)));
}

}  // namespace
