// The load generator, and what bench/run_scale.py found with it: the
// collector must take a burst of connections without the kernel dropping
// SYNs (which costs each dropped device a retry of 1 s or more).
#include <gtest/gtest.h>

#include <fcntl.h>
#include <poll.h>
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

// A fleet reconnecting at once (after a collector restart or a network
// outage) must fit in the listen queue: the kernel drops SYNs that don't fit,
// and each dropped device retries only after a second or more. Measured with
// bench/run_scale.py: a backlog of 16 stretched 1000 TLS devices' reconnect
// past a minute. Here the collector's loop isn't running yet, so nothing is
// accepted and every connection has to wait in the queue. 120 stays under
// macOS's default limit of 128.
TEST(Collector, ListenQueueHoldsAReconnectBurst) {
    constexpr int kConnections = 120;
    if (!ensure_open_files(2 * kConnections + 64)) GTEST_SKIP() << "open file limit too low";
    etg::Collector col(RunningCollector::make_config(etg::Proto::Tcp, 0, etg::CollectorConfig{}.max_ahead));
    std::string err;
    ASSERT_TRUE(col.open(&err)) << err;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(col.port());
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    std::vector<int> fds;
    for (int i = 0; i < kConnections; ++i) {
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        ASSERT_GE(fd, 0);
        ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
        fds.push_back(fd);
    }
    // Connected = writable without error. Well under the first SYN retry (1 s).
    int connected = 0;
    const auto deadline = std::chrono::steady_clock::now() + 500ms;
    std::vector<bool> done(fds.size(), false);
    while (connected < kConnections && std::chrono::steady_clock::now() < deadline) {
        for (std::size_t i = 0; i < fds.size(); ++i) {
            if (done[i]) continue;
            pollfd p{fds[i], POLLOUT, 0};
            if (::poll(&p, 1, 0) == 1 && (p.revents & POLLOUT)) {
                int soerr = 1;
                socklen_t len = sizeof soerr;
                ::getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &soerr, &len);
                if (soerr == 0) {
                    done[i] = true;
                    ++connected;
                }
            }
        }
        std::this_thread::sleep_for(5ms);
    }
    EXPECT_EQ(connected, kConnections) << "the listen queue dropped connections";

    // And once the loop runs, it takes them all.
    std::atomic<bool> stop{false};
    std::thread loop([&] { col.run(stop); });
    EXPECT_TRUE(wait_until([&] { return col.stats().connections == static_cast<std::uint64_t>(kConnections); }, 5000ms))
        << col.stats().connections;
    stop = true;
    loop.join();
    for (const int fd : fds) ::close(fd);
}

// The same burst through the load generator, end to end.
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

// The collector's event loop, on every backend in the build.
std::string backend_name(const ::testing::TestParamInfo<etg::Poller::Backend>& p) { return etg::Poller::name(p.param); }

class CollectorEventLoop : public ::testing::TestWithParam<etg::Poller::Backend> {
protected:
    etg::CollectorConfig config() const {
        auto c = RunningCollector::make_config(etg::Proto::Tcp, 0, etg::CollectorConfig{}.max_ahead);
        c.event_loop = GetParam();
        return c;
    }
};

TEST_P(CollectorEventLoop, ManyDevicesDeliverEverything) {
    if (!ensure_open_files(2 * 200 + 64)) GTEST_SKIP() << "open file limit too low";
    RunningCollector col(config());
    auto cfg = plain_config(col.port(), 200);
    cfg.rate_hz = 100;
    etg::LoadGen gen(cfg);
    std::atomic<bool> stop{false};
    std::string err;
    ASSERT_TRUE(gen.run(stop, &err)) << err;
    ASSERT_TRUE(col.wait_records(gen.stats().records_sent)) << col.stats().records << " of " << gen.stats().records_sent;
    EXPECT_EQ(col.stats().missing_frames, 0u);
    EXPECT_EQ(col.collector().devices().size(), 200u);
}

// Devices come and go: closed connections free their slots, and new ones
// reuse them without picking up anything from the old occupant.
TEST_P(CollectorEventLoop, ConnectionsComeAndGo) {
    RunningCollector col(config());
    std::uint64_t sent = 0;
    for (int round = 0; round < 6; ++round) {
        auto cfg = plain_config(col.port(), 25);
        cfg.first_device_id = static_cast<std::uint16_t>(1 + 25 * round);
        cfg.duration_s = 0.2;
        etg::LoadGen gen(cfg);
        std::atomic<bool> stop{false};
        std::string err;
        ASSERT_TRUE(gen.run(stop, &err)) << err;
        sent += gen.stats().records_sent;
        ASSERT_TRUE(col.wait_records(sent)) << "round " << round;
    }
    const auto s = col.stats();
    EXPECT_EQ(s.records, sent);
    EXPECT_EQ(s.connections, 150u);
    EXPECT_EQ(s.missing_frames, 0u);
    EXPECT_EQ(s.duplicate_frames, 0u);
    EXPECT_EQ(col.collector().devices().size(), 150u);
}

INSTANTIATE_TEST_SUITE_P(AllBackends, CollectorEventLoop, ::testing::ValuesIn(etg::Poller::available()),
                         backend_name);
