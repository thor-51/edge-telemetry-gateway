// Session state in the collector: idle sessions are freed (gap G6), a session
// that comes back continues where it was, and the number of sessions is
// capped. Frames are written by hand so every sequence number is chosen.
#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <initializer_list>
#include <string>

#include "e2e_helpers.hpp"
#include "etg/clock.hpp"
#include "etg/protocol.hpp"

using namespace etg_test;

namespace {

// A plain TCP connection that sends frames with chosen seqs.
class RawDevice {
public:
    RawDevice(std::uint16_t port, std::uint16_t device, std::uint16_t session) : device_(device), session_(session) {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) throw std::runtime_error("connect");
    }
    ~RawDevice() {
        if (fd_ >= 0) ::close(fd_);
    }
    RawDevice(const RawDevice&) = delete;
    RawDevice& operator=(const RawDevice&) = delete;

    void send(std::initializer_list<std::uint32_t> seqs) {
        for (const std::uint32_t s : seqs) send_one(s);
    }
    void send_range(std::uint32_t from, std::uint32_t to) {  // [from, to)
        for (std::uint32_t s = from; s != to; ++s) send_one(s);
    }

private:
    void send_one(std::uint32_t seq) {
        etg::proto::FrameHeader h;
        h.device_id = device_;
        h.session_id = session_;
        h.seq = seq;
        etg::proto::Reading r{};
        r.sensor_id = 1;
        r.timestamp_us = etg::now_us();
        std::array<std::uint8_t, etg::proto::frame_size_for(1)> buf{};
        const std::size_t n = etg::proto::encode_frame(h, &r, 1, buf.data(), buf.size());
        ASSERT_EQ(::send(fd_, buf.data(), n, 0), static_cast<ssize_t>(n));
    }
    int fd_ = -1;
    std::uint16_t device_, session_;
};

etg::CollectorConfig config(std::uint64_t idle_ms) {
    auto c = RunningCollector::make_config(etg::Proto::Tcp, 0, etg::CollectorConfig{}.max_ahead);
    c.session_idle_timeout_ms = idle_ms;
    return c;
}

bool wait_evicted(const RunningCollector& col, std::uint64_t n) {
    return wait_until([&] { return col.stats().sessions_evicted >= n; }, 5000ms);
}

}  // namespace

TEST(Sessions, IdleSessionIsFreedAndItsDeviceStaysListed) {
    RunningCollector col(config(200));
    {
        RawDevice d(col.port(), 7, 1);
        d.send_range(0, 10);
        ASSERT_TRUE(col.wait_records(10));
        EXPECT_EQ(col.stats().sessions_active, 1u);
    }
    ASSERT_TRUE(wait_evicted(col, 1));
    const auto s = col.stats();
    EXPECT_EQ(s.sessions_active, 0u);
    EXPECT_EQ(s.records, 10u);
    EXPECT_EQ(s.missing_frames, 0u);
    const auto devices = col.collector().devices();
    ASSERT_EQ(devices.count(7), 1u);  // per-device totals are kept
    EXPECT_EQ(devices.at(7).records, 10u);
}

// The case that makes the tombstone necessary: a gateway that was away for
// longer than the timeout comes back with the same session and continues.
// Without the tombstone its first frame (seq 10) would look like a new
// session and 10 frames would be reported missing.
TEST(Sessions, ASessionThatComesBackContinuesWhereItWas) {
    RunningCollector col(config(200));
    {
        RawDevice d(col.port(), 3, 9);
        d.send_range(0, 10);
        ASSERT_TRUE(col.wait_records(10));
    }
    ASSERT_TRUE(wait_evicted(col, 1));
    RawDevice back(col.port(), 3, 9);
    back.send({5, 9});  // resends from before the eviction: duplicates
    back.send_range(10, 20);
    ASSERT_TRUE(col.wait_records(20));
    ASSERT_TRUE(wait_until([&] { return col.stats().duplicate_frames == 2; }, 2000ms));
    const auto s = col.stats();
    EXPECT_EQ(s.sessions_resumed, 1u);
    EXPECT_EQ(s.missing_frames, 0u);
    EXPECT_EQ(s.records, 20u);
    EXPECT_EQ(s.sessions_active, 1u);
}

// A gap still open when the session goes idle is final: counted once, in the
// totals and for its device, and not again when the session resumes.
TEST(Sessions, GapsOpenAtEvictionAreCountedOnce) {
    RunningCollector col(config(200));
    {
        RawDevice d(col.port(), 4, 2);
        d.send({0, 1, 2, 3, 4, 7, 8, 9});  // 5 and 6 never arrive
        ASSERT_TRUE(col.wait_records(8));
        EXPECT_EQ(col.stats().missing_frames, 2u);  // open gap, already reported
    }
    ASSERT_TRUE(wait_evicted(col, 1));
    EXPECT_EQ(col.stats().missing_frames, 2u);
    EXPECT_EQ(col.collector().devices().at(4).missing_frames, 2u);

    RawDevice back(col.port(), 4, 2);
    back.send_range(10, 15);
    ASSERT_TRUE(col.wait_records(13));
    EXPECT_EQ(col.stats().missing_frames, 2u);
    EXPECT_EQ(col.collector().devices().at(4).missing_frames, 2u);
}

// A connected gateway sends heartbeats while it has no data, so its session
// is never idle, however long it waits.
TEST(Sessions, AConnectedGatewayIsNeverEvicted) {
    RunningCollector col(config(300));
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.rate_hz = 1;  // almost nothing to send: heartbeats keep it alive
    cfg.heartbeat_ms = 50;
    etg::Gateway gw(cfg);
    gw.start();
    ASSERT_TRUE(wait_until([&] { return col.stats().sessions_active == 1; }, 3000ms));
    std::this_thread::sleep_for(1200ms);
    EXPECT_EQ(col.stats().sessions_evicted, 0u);
    EXPECT_EQ(col.stats().sessions_active, 1u);
    gw.stop();
}

TEST(Sessions, NewSessionsBeyondTheCapAreRefused) {
    auto cfg = config(0);
    cfg.max_sessions = 5;
    RunningCollector col(cfg);
    for (std::uint16_t session = 0; session < 8; ++session) {
        RawDevice s(col.port(), 1, session);
        s.send({0, 1});
    }
    ASSERT_TRUE(wait_until([&] { return col.stats().sessions_refused == 6; }, 3000ms)) << col.stats().sessions_refused;
    const auto s = col.stats();
    EXPECT_EQ(s.sessions_active, 5u);
    EXPECT_EQ(s.records, 10u);
}

TEST(Sessions, OldestEvictedSessionsAreForgottenFirst) {
    auto cfg = config(150);
    cfg.max_retired_sessions = 3;
    RunningCollector col(cfg);
    for (std::uint16_t session = 1; session <= 5; ++session) {
        RawDevice d(col.port(), 2, session);
        d.send({0});
        ASSERT_TRUE(col.wait_records(session));
        ASSERT_TRUE(wait_evicted(col, session));  // evicted one at a time, in order
    }
    ASSERT_TRUE(wait_until([&] { return col.stats().sessions_forgotten == 2; }, 3000ms));

    // Session 5 is remembered: it continues. Session 1 is forgotten: like
    // one first seen by a restarted collector, its earlier seqs count as
    // missing.
    RawDevice five(col.port(), 2, 5);
    five.send({1});
    RawDevice one(col.port(), 2, 1);
    one.send({1});
    ASSERT_TRUE(col.wait_records(7));
    const auto s = col.stats();
    EXPECT_EQ(s.sessions_resumed, 1u);
    EXPECT_EQ(s.missing_frames, 1u);
}

TEST(Sessions, UdpKeysNeedATimeoutLongerThanTheReplayWindow) {
    etg::CollectorConfig cfg = RunningCollector::make_config(etg::Proto::Udp, 0, etg::CollectorConfig{}.max_ahead);
    cfg.udp_keys[1] = etg::udp_auth::Key{};
    cfg.udp_max_age_ms = 30000;
    cfg.udp_max_skew_ms = 5000;
    cfg.session_idle_timeout_ms = 35000;
    std::string err;
    EXPECT_FALSE(etg::Collector(cfg).open(&err));
    EXPECT_NE(err.find("replay window"), std::string::npos) << err;
    cfg.session_idle_timeout_ms = 35001;
    EXPECT_TRUE(etg::Collector(cfg).open(&err)) << err;
}
