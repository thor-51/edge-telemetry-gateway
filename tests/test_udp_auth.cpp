// Authenticated UDP: the tag is computed as documented, any change to a
// datagram is caught, replays are refused, and the pipeline still delivers.
#include <gtest/gtest.h>

#include <openssl/evp.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <thread>
#include <vector>

#include "e2e_helpers.hpp"
#include "etg/crc32.hpp"
#include "etg/protocol.hpp"
#include "etg/udp_auth.hpp"

using namespace etg::udp_auth;
using etg_test::RunningCollector;
using etg_test::base_config;
using etg_test::run_to_completion;
using etg_test::wait_until;
using namespace std::chrono_literals;

namespace {

Key key_of(std::uint8_t fill) {
    Key k{};
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = static_cast<std::uint8_t>(fill + i);
    return k;
}

// A real frame from device `device` with `n` records.
std::vector<std::uint8_t> make_frame(std::uint16_t device, std::uint32_t seq, std::size_t n = 8) {
    etg::proto::FrameHeader h;
    h.device_id = device;
    h.session_id = 77;
    h.seq = seq;
    std::vector<etg::proto::Reading> rs(n);
    for (std::size_t i = 0; i < n; ++i) {
        rs[i].sensor_id = static_cast<std::uint16_t>(i);
        rs[i].value = static_cast<float>(i) * 1.5f;
        rs[i].timestamp_us = 1000 + i;
    }
    std::vector<std::uint8_t> buf(etg::proto::kMaxFrameSize + kTrailerSize);
    const std::size_t len = etg::proto::encode_frame(h, rs.data(), n, buf.data(), buf.size());
    buf.resize(len);
    return buf;
}

std::vector<std::uint8_t> seal(const Key& key, std::vector<std::uint8_t> frame, std::uint64_t ts_ms) {
    Signer s(key);
    const std::size_t frame_len = frame.size();
    frame.resize(frame_len + kTrailerSize);
    EXPECT_EQ(s.seal(frame.data(), frame_len, frame.size(), ts_ms), frame.size());
    return frame;
}

struct Fixture {
    std::map<std::uint16_t, Key> keys{{1, key_of(10)}, {2, key_of(20)}};
    std::uint64_t now = 1'800'000'000'000;  // a fixed "wall clock" for unit tests
    VerifierConfig cfg() const {
        VerifierConfig c;
        c.not_before_ms = now - 60'000;
        return c;
    }
};

Verdict check(Verifier& v, const std::vector<std::uint8_t>& d, std::uint64_t now) {
    std::size_t frame_len = 0;
    return v.verify(d.data(), d.size(), now, frame_len);
}

}  // namespace

// ---- The tag itself ----------------------------------------------------------

TEST(UdpAuth, TagIsTruncatedHmacSha256OverLabelFrameAndTimestamp) {
    // Recompute the tag independently with OpenSSL's one-shot HMAC, from the
    // definition in udp_auth.hpp, so the format can't drift unnoticed.
    const Key key = key_of(10);
    const auto frame = make_frame(1, 5);
    const std::uint64_t ts = 0x0102030405060708ull;
    const auto d = seal(key, frame, ts);

    std::vector<std::uint8_t> msg(reinterpret_cast<const std::uint8_t*>("etg-udp-v1"),
                                  reinterpret_cast<const std::uint8_t*>("etg-udp-v1") + 10);
    msg.insert(msg.end(), frame.begin(), frame.end());
    for (int i = 0; i < 8; ++i) msg.push_back(static_cast<std::uint8_t>(ts >> (8 * i)));
    std::uint8_t full[32];
    std::size_t full_len = 0;
    ASSERT_NE(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.data(), key.size(), msg.data(), msg.size(),
                        full, sizeof full, &full_len),
              nullptr);

    ASSERT_EQ(d.size(), frame.size() + 24);
    EXPECT_EQ(std::memcmp(d.data(), frame.data(), frame.size()), 0) << "the frame itself is unchanged";
    EXPECT_EQ(std::memcmp(d.data() + frame.size(), msg.data() + msg.size() - 8, 8), 0) << "timestamp, little-endian";
    EXPECT_EQ(std::memcmp(d.data() + frame.size() + 8, full, kTagSize), 0) << "tag = HMAC-SHA256 truncated to 16";
}

TEST(UdpAuth, AuthenticDatagramVerifiesAndYieldsTheFrame) {
    Fixture fx;
    Verifier v(fx.keys, fx.cfg());
    const auto frame = make_frame(1, 5);
    const auto d = seal(fx.keys[1], frame, fx.now);
    std::size_t frame_len = 0;
    ASSERT_EQ(v.verify(d.data(), d.size(), fx.now, frame_len), Verdict::Ok);
    EXPECT_EQ(frame_len, frame.size());
    etg::proto::DecodedFrame out;
    EXPECT_EQ(etg::proto::decode_frame(d.data(), frame_len, out), etg::proto::DecodeStatus::Ok);
    EXPECT_EQ(out.header.seq, 5u);
}

TEST(UdpAuth, EverySingleBitFlipIsRejected) {
    // Flip each of the datagram's ~1,800 bits in turn: header, records, CRC,
    // timestamp and tag. None may verify.
    Fixture fx;
    Verifier v(fx.keys, fx.cfg());
    const auto d = seal(fx.keys[1], make_frame(1, 5, 64), fx.now);
    for (std::size_t byte = 0; byte < d.size(); ++byte) {
        for (int bit = 0; bit < 8; ++bit) {
            auto m = d;
            m[byte] ^= static_cast<std::uint8_t>(1u << bit);
            const Verdict got = check(v, m, fx.now);
            ASSERT_NE(got, Verdict::Ok) << "byte " << byte << " bit " << bit;
        }
    }
}

TEST(UdpAuth, TruncatedOrExtendedDatagramsAreRejected) {
    Fixture fx;
    Verifier v(fx.keys, fx.cfg());
    const auto d = seal(fx.keys[1], make_frame(1, 5), fx.now);
    for (std::size_t len = 0; len < d.size(); ++len) {
        std::size_t frame_len = 0;
        EXPECT_NE(v.verify(d.data(), len, fx.now, frame_len), Verdict::Ok) << len;
    }
    auto longer = d;
    longer.push_back(0);
    EXPECT_NE(check(v, longer, fx.now), Verdict::Ok);
}

TEST(UdpAuth, ADeviceCanOnlySendAsItself) {
    Fixture fx;
    Verifier v(fx.keys, fx.cfg());
    // Device 2 signs a frame that claims to be from device 1.
    EXPECT_EQ(check(v, seal(fx.keys[2], make_frame(1, 5), fx.now), fx.now), Verdict::BadTag);
    // Device 1's genuine datagram, relabelled as device 2 in transit.
    auto d = seal(fx.keys[1], make_frame(1, 5), fx.now);
    d[4] = 2;
    EXPECT_EQ(check(v, d, fx.now), Verdict::BadTag);
    // A device the collector has no key for.
    EXPECT_EQ(check(v, seal(key_of(30), make_frame(3, 5), fx.now), fx.now), Verdict::UnknownDevice);
    // An unauthenticated frame of exactly the right length to hold a trailer.
    auto plain = make_frame(1, 5);
    plain.resize(plain.size() + kTrailerSize, 0);
    EXPECT_EQ(check(v, plain, fx.now), Verdict::BadTag);
    // An unauthenticated frame too short to hold one (1 record: 36 bytes).
    EXPECT_EQ(check(v, make_frame(1, 5, 1), fx.now), Verdict::Malformed);
}

TEST(UdpAuth, TimeWindowRejectsOldFutureAndPreStartFrames) {
    Fixture fx;
    VerifierConfig c;
    c.max_age_ms = 30'000;
    c.max_skew_ms = 5'000;
    c.not_before_ms = fx.now - 10'000;  // collector started 10 s ago
    Verifier v(fx.keys, c);
    auto at = [&](std::int64_t offset_ms) {
        return check(v, seal(fx.keys[1], make_frame(1, 5), fx.now + offset_ms), fx.now);
    };
    EXPECT_EQ(at(0), Verdict::Ok);
    EXPECT_EQ(at(5'000), Verdict::Ok) << "within the allowed skew";
    EXPECT_EQ(at(5'001), Verdict::Future);
    EXPECT_EQ(at(-10'000 - 5'000), Verdict::Ok) << "just before start, within skew";
    EXPECT_EQ(at(-10'000 - 5'001), Verdict::Stale) << "from before the collector started";

    // Long-running collector: the age limit applies.
    VerifierConfig old = c;
    old.not_before_ms = fx.now - 3'600'000;
    Verifier v2(fx.keys, old);
    EXPECT_EQ(check(v2, seal(fx.keys[1], make_frame(1, 5), fx.now - 30'000), fx.now), Verdict::Ok);
    EXPECT_EQ(check(v2, seal(fx.keys[1], make_frame(1, 5), fx.now - 30'001), fx.now), Verdict::Stale);
}

// ---- Key files ---------------------------------------------------------------

namespace {
struct TempKeyFile {
    std::string path;
    TempKeyFile(const std::string& text, mode_t mode = 0600) {
        char tmpl[] = "/tmp/etg-keys-XXXXXX";
        const int fd = ::mkstemp(tmpl);
        path = tmpl;
        EXPECT_EQ(::write(fd, text.data(), text.size()), static_cast<ssize_t>(text.size()));
        ::close(fd);
        ::chmod(path.c_str(), mode);
    }
    ~TempKeyFile() { std::remove(path.c_str()); }
};
const std::string kHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
}  // namespace

TEST(UdpAuthKeys, LoadsAWellFormedFile) {
    TempKeyFile f("# fleet keys\n\n1 " + kHex + "\n65535 " + std::string(64, 'F') + "  # last one\n");
    std::map<std::uint16_t, Key> keys;
    std::string err;
    ASSERT_TRUE(load_keys(f.path, keys, &err)) << err;
    ASSERT_EQ(keys.size(), 2u);
    EXPECT_EQ(keys[1][0], 0x00);
    EXPECT_EQ(keys[1][31], 0x1f);
    EXPECT_EQ(keys[65535][7], 0xff);
}

TEST(UdpAuthKeys, RefusesBadFilesWithAReason) {
    struct Case {
        std::string text;
        mode_t mode;
        const char* expect;
    };
    const std::vector<Case> cases = {
        {"1 " + kHex + "\n", 0644, "chmod 600"},
        {"1 " + kHex + "\n", 0660, "chmod 600"},
        {"1 " + kHex.substr(2) + "\n", 0600, "64 hex digits"},
        {"1 " + kHex.substr(0, 62) + "zz\n", 0600, "not hex"},
        {"70000 " + kHex + "\n", 0600, "0-65535"},
        {"-1 " + kHex + "\n", 0600, "0-65535"},
        {"1 " + kHex + "\n1 " + kHex + "\n", 0600, "twice"},
        {"1 " + kHex + " extra\n", 0600, "expected"},
        {"# nothing\n", 0600, "no keys"},
    };
    for (const auto& c : cases) {
        TempKeyFile f(c.text, c.mode);
        std::map<std::uint16_t, Key> keys;
        std::string err;
        EXPECT_FALSE(load_keys(f.path, keys, &err)) << c.text;
        EXPECT_NE(err.find(c.expect), std::string::npos) << "got: " << err;
    }
}

// ---- Through the real gateway and collector -----------------------------------

namespace {

etg::CollectorConfig auth_collector_config(const std::map<std::uint16_t, Key>& keys) {
    etg::CollectorConfig c = RunningCollector::make_config(etg::Proto::Udp, 0, etg::CollectorConfig{}.max_ahead);
    c.udp_keys = keys;
    return c;
}

etg::GatewayConfig auth_gateway_config(std::uint16_t port, std::uint16_t device, const Key& key) {
    etg::GatewayConfig c = base_config(etg::Proto::Udp, port);
    c.device_id = device;
    c.udp_auth = true;
    c.udp_key = key;
    return c;
}

// A UDP socket that records every datagram sent to it: stands in for an
// attacker on the path.
class Tap {
public:
    Tap() {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a);
        socklen_t len = sizeof a;
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &len);
        port_ = ntohs(a.sin_port);
        int big = 8 << 20;
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    }
    ~Tap() { ::close(fd_); }
    std::uint16_t port() const { return port_; }
    std::vector<std::vector<std::uint8_t>> drain() {
        std::vector<std::vector<std::uint8_t>> out;
        std::uint8_t buf[2048];
        for (;;) {
            const ssize_t n = ::recv(fd_, buf, sizeof buf, MSG_DONTWAIT);
            if (n <= 0) break;
            out.emplace_back(buf, buf + n);
        }
        return out;
    }

private:
    int fd_ = -1;
    std::uint16_t port_ = 0;
};

void send_all_to(std::uint16_t port, const std::vector<std::vector<std::uint8_t>>& datagrams) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for (const auto& d : datagrams) {
        ::sendto(fd, d.data(), d.size(), 0, reinterpret_cast<sockaddr*>(&a), sizeof a);
        std::this_thread::sleep_for(50us);  // don't overrun the receive buffer
    }
    ::close(fd);
}

// Records what device 1 sends: real, correctly signed datagrams.
std::vector<std::vector<std::uint8_t>> capture(const Key& key, std::uint64_t readings) {
    Tap tap;
    auto cfg = auth_gateway_config(tap.port(), 1, key);
    cfg.rate_hz = 20000;
    cfg.max_readings = readings;
    cfg.heartbeat_ms = 0;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    auto out = tap.drain();
    EXPECT_EQ(out.size(), gw->stats().frames_sent);
    return out;
}

std::uint64_t records_in(const std::vector<std::vector<std::uint8_t>>& ds) {
    std::uint64_t n = 0;
    for (const auto& d : ds) {
        etg::proto::DecodedFrame f;
        if (etg::proto::decode_frame(d.data(), d.size() - kTrailerSize, f) == etg::proto::DecodeStatus::Ok) {
            n += f.header.record_count;
        }
    }
    return n;
}

}  // namespace

TEST(UdpAuthEndToEnd, AuthenticatedGatewayDeliversEverything) {
    const std::map<std::uint16_t, Key> keys{{1, key_of(10)}};
    RunningCollector col(auth_collector_config(keys));
    auto cfg = auth_gateway_config(col.port(), 1, keys.at(1));
    cfg.rate_hz = 20000;
    cfg.max_readings = 20000;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    ASSERT_TRUE(col.wait_records(gw->stats().records_sent));
    const auto c = col.stats();
    EXPECT_EQ(c.records, gw->stats().records_sent);
    EXPECT_EQ(c.udp_auth_failures, 0u);
    EXPECT_EQ(c.udp_stale, 0u);
    EXPECT_EQ(c.header_errors, 0u);
    // bytes_sent counts what went on the wire, trailer included.
    EXPECT_EQ(gw->stats().bytes_sent, c.bytes_received);
}

TEST(UdpAuthEndToEnd, UnauthenticatedAndWrongKeyGatewaysGetNothingIn) {
    const std::map<std::uint16_t, Key> keys{{1, key_of(10)}, {2, key_of(20)}};
    RunningCollector col(auth_collector_config(keys));

    auto plain = base_config(etg::Proto::Udp, col.port());
    plain.device_id = 1;
    plain.rate_hz = 20000;
    plain.max_readings = 5000;
    auto g1 = std::make_unique<etg::Gateway>(plain);
    run_to_completion(*g1);

    auto wrong = auth_gateway_config(col.port(), 1, keys.at(2));  // device 1 with device 2's key
    wrong.rate_hz = 20000;
    wrong.max_readings = 5000;
    auto g2 = std::make_unique<etg::Gateway>(wrong);
    run_to_completion(*g2);

    auto unknown = auth_gateway_config(col.port(), 9, key_of(90));
    unknown.rate_hz = 20000;
    unknown.max_readings = 5000;
    auto g3 = std::make_unique<etg::Gateway>(unknown);
    run_to_completion(*g3);

    // A plaintext frame with very few records is shorter than any signed
    // datagram can be (header + trailer = 40 bytes), so it's rejected as
    // malformed before a tag is even looked for; the rest fail the tag. A
    // slow collector makes such small frames likelier (the flush timer
    // fires between readings), which is how this test first failed under
    // ASan. The wrong-key gateway's datagrams are full-size and signed, so
    // they always fail on the tag.
    const auto plain_frames = g1->stats().frames_sent;
    const auto wrong_frames = g2->stats().frames_sent;
    const auto rejected = [&] {
        const auto s = col.stats();
        return s.udp_auth_failures + s.header_errors;
    };
    ASSERT_TRUE(wait_until([&] { return rejected() >= plain_frames + wrong_frames; }, 3000ms));
    ASSERT_TRUE(wait_until([&] { return col.stats().udp_unknown_device >= g3->stats().frames_sent; }, 3000ms));
    const auto c = col.stats();
    EXPECT_EQ(c.records, 0u);
    EXPECT_EQ(c.udp_auth_failures + c.header_errors, plain_frames + wrong_frames);
    EXPECT_GE(c.udp_auth_failures, wrong_frames);
    EXPECT_EQ(c.udp_unknown_device, g3->stats().frames_sent);
}

TEST(UdpAuthEndToEnd, RecordedDatagramsCannotBeReplayed) {
    const std::map<std::uint16_t, Key> keys{{1, key_of(10)}};
    const auto recorded = capture(keys.at(1), 4000);
    ASSERT_GT(recorded.size(), 10u);
    const auto total = records_in(recorded);

    // An attacker on the path delivers the real datagrams, then plays them
    // all again. The first copy of each counts; every replay is dropped.
    {
        RunningCollector col(auth_collector_config(keys));
        send_all_to(col.port(), recorded);
        ASSERT_TRUE(col.wait_records(total));
        send_all_to(col.port(), recorded);
        ASSERT_TRUE(wait_until([&] { return col.stats().duplicate_frames >= recorded.size(); }, 3000ms));
        const auto c = col.stats();
        EXPECT_EQ(c.records, total) << "replays were counted as new data";
        EXPECT_EQ(c.duplicate_frames, recorded.size());
    }

    // The collector restarts, forgetting which sequence numbers it has seen.
    // The recordings are now older than its start (beyond the allowed skew),
    // so the timestamp rejects them instead.
    std::this_thread::sleep_for(50ms);
    auto cfg = auth_collector_config(keys);
    cfg.udp_max_skew_ms = 20;  // small, so the test needn't wait 5 s
    RunningCollector restarted(cfg);
    send_all_to(restarted.port(), recorded);
    ASSERT_TRUE(wait_until([&] { return restarted.stats().udp_stale >= recorded.size(); }, 3000ms));
    EXPECT_EQ(restarted.stats().records, 0u);
}

TEST(UdpAuthEndToEnd, AlteredRecordingsAreRejected) {
    // Change one reading's value in each recorded datagram (and even fix
    // up the CRC): without the key, the tag can't be made to match.
    const std::map<std::uint16_t, Key> keys{{1, key_of(10)}};
    auto recorded = capture(keys.at(1), 2000);
    for (auto& d : recorded) {
        const std::size_t frame_len = d.size() - kTrailerSize;
        d[etg::proto::kHeaderSize + 8] ^= 0x40;  // a byte of the first record's value
        const std::uint32_t crc = etg::crc32(d.data(), frame_len - 4);
        for (int i = 0; i < 4; ++i) d[frame_len - 4 + i] = static_cast<std::uint8_t>(crc >> (8 * i));
    }
    RunningCollector col(auth_collector_config(keys));
    send_all_to(col.port(), recorded);
    ASSERT_TRUE(wait_until([&] { return col.stats().udp_auth_failures >= recorded.size(); }, 3000ms));
    EXPECT_EQ(col.stats().records, 0u);
    EXPECT_EQ(col.stats().crc_errors, 0u) << "the CRC was valid: only the tag caught it";
}

TEST(UdpAuthEndToEnd, DamageInTransitIsCaughtByTheTag) {
    // Fault injection flips a bit in 5% of datagrams after sealing. With
    // authentication on, the tag catches them (before the CRC is looked at).
    const std::map<std::uint16_t, Key> keys{{1, key_of(10)}};
    RunningCollector col(auth_collector_config(keys));
    auto cfg = auth_gateway_config(col.port(), 1, keys.at(1));
    cfg.rate_hz = 20000;
    cfg.max_readings = 20000;
    cfg.inject_corrupt_rate = 0.05;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    const auto g = gw->stats();
    ASSERT_GT(g.injected_corruptions, 0u);
    ASSERT_TRUE(wait_until([&] { return col.stats().udp_auth_failures >= g.injected_corruptions; }, 3000ms));
    const auto c = col.stats();
    EXPECT_EQ(c.udp_auth_failures, g.injected_corruptions);
    EXPECT_EQ(c.crc_errors, 0u);
    // Each rejected frame leaves a sequence gap, seen when the next frame
    // arrives; if the very last frame was the damaged one, nothing follows
    // to reveal it (the same allowance as the plain UDP drop test).
    EXPECT_LE(c.missing_frames, g.injected_corruptions);
    EXPECT_GE(c.missing_frames + 1, g.injected_corruptions);
}
