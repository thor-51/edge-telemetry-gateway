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

}  // namespace
