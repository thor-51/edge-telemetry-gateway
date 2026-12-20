// The load generator, and what bench/run_scale.py found with it: the
// collector must take a burst of connections without the kernel dropping
// SYNs (which costs each dropped device a retry of 1 s or more).
#include <gtest/gtest.h>

#include <sys/resource.h>

#include <atomic>
#include <string>
#include <thread>
#include <vector>

#include "e2e_helpers.hpp"
#include "etg/loadgen.hpp"

using namespace etg_test;

namespace {

// Both ends of every connection are in this process. macOS starts with a
// limit of 256 open files.
bool ensure_open_files(rlim_t need) {
    rlimit rl{};
    if (::getrlimit(RLIMIT_NOFILE, &rl) != 0) return false;
    if (rl.rlim_cur >= need) return true;
    rl.rlim_cur = rl.rlim_max == RLIM_INFINITY ? need : std::min<rlim_t>(need, rl.rlim_max);
    return ::setrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur >= need;
}

etg::LoadGenConfig plain_config(std::uint16_t port, std::size_t devices) {
    etg::LoadGenConfig c;
    c.port = port;
    c.devices = devices;
    c.first_device_id = 100;
    c.rate_hz = 200;
    c.records_per_frame = 10;
    c.duration_s = 0.5;
    c.connect_timeout_s = 10;
    return c;
}

}  // namespace

TEST(LoadGen, EveryReadingFromEveryDeviceArrives) {
    RunningCollector col(etg::Proto::Tcp);
    etg::LoadGen gen(plain_config(col.port(), 20));
    std::atomic<bool> stop{false};
    std::string err;
    ASSERT_TRUE(gen.run(stop, &err)) << err;
    const etg::LoadGenStats s = gen.stats();
    EXPECT_EQ(s.devices_connected, 20u);
    EXPECT_EQ(s.connect_failures, 0u);
    EXPECT_EQ(s.disconnects, 0u);
    EXPECT_GT(s.records_sent, 0u);
    EXPECT_EQ(s.records_sent % 10, 0u);  // whole frames only
    EXPECT_GT(s.bytes_received, 0u);     // the collector ACKed

    ASSERT_TRUE(col.wait_records(s.records_sent)) << col.stats().records << " of " << s.records_sent;
    const etg::CollectorStats cs = col.stats();
    EXPECT_EQ(cs.records, s.records_sent);
    EXPECT_EQ(cs.missing_frames, 0u);
    EXPECT_EQ(cs.duplicate_frames, 0u);
    EXPECT_EQ(cs.connections, 20u);

    // Each simulated device is a separate device to the collector.
    const auto devices = col.collector().devices();
    ASSERT_EQ(devices.size(), 20u);
    std::uint64_t total = 0;
    for (std::uint16_t id = 100; id < 120; ++id) {
        const auto it = devices.find(id);
        ASSERT_NE(it, devices.end()) << id;
        EXPECT_GT(it->second.records, 0u) << id;
        total += it->second.records;
    }
    EXPECT_EQ(total, s.records_sent);
}

TEST(LoadGen, FailsClearlyWithoutACollector) {
    // Find a port nobody listens on: open a collector and close it again.
    std::uint16_t port = 0;
    {
        RunningCollector col(etg::Proto::Tcp);
        port = col.port();
    }
    auto cfg = plain_config(port, 3);
    cfg.connect_timeout_s = 2;
    etg::LoadGen gen(cfg);
    std::atomic<bool> stop{false};
    std::string err;
    EXPECT_FALSE(gen.run(stop, &err));
    EXPECT_NE(err.find("no device could connect"), std::string::npos) << err;
    EXPECT_EQ(gen.stats().connect_failures, 3u);
}

TEST(LoadGen, RejectsAnEmptyFleet) {
    auto cfg = plain_config(9, 0);
    etg::LoadGen gen(cfg);
    std::atomic<bool> stop{false};
    std::string err;
    EXPECT_FALSE(gen.run(stop, &err));
    EXPECT_NE(err.find("at least one device"), std::string::npos) << err;
}

// A fleet connecting at once, end to end.
TEST(LoadGen, ConnectionBurstDeliversEverything) {
    constexpr std::size_t kDevices = 120;
    if (!ensure_open_files(2 * kDevices + 64)) GTEST_SKIP() << "open file limit too low";
    RunningCollector col(etg::Proto::Tcp);
    auto cfg = plain_config(col.port(), kDevices);
    cfg.rate_hz = 100;  // a frame every 100 ms, so every device sends within the run
    cfg.duration_s = 0.3;
    etg::LoadGen gen(cfg);
    std::atomic<bool> stop{false};
    std::string err;
    ASSERT_TRUE(gen.run(stop, &err)) << err;
    const etg::LoadGenStats s = gen.stats();
    EXPECT_EQ(s.devices_connected, kDevices);
    ASSERT_TRUE(col.wait_records(s.records_sent)) << col.stats().records << " of " << s.records_sent;
    EXPECT_EQ(col.stats().connections, kDevices);
    EXPECT_EQ(col.collector().devices().size(), kDevices);
}
