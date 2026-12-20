// Mutual TLS between gateway and collector: the delivery guarantees still
// hold with TLS on, and every way a connection should be refused is.
#include <gtest/gtest.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <memory>
#include <string>
#include <thread>

#include "e2e_helpers.hpp"
#include "etg/loadgen.hpp"
#include "tls_helpers.hpp"

using namespace etg_test;
using Role = etg::tls::Context::Role;

namespace {

std::shared_ptr<const etg::tls::Context> context(Role role, const etg::tls::Files& files) {
    std::string err;
    auto ctx = etg::tls::Context::create(role, files, &err);
    if (!ctx) throw std::runtime_error("TLS context: " + err);
    return ctx;
}

etg::CollectorConfig tls_collector_config(const etg::tls::Files& server, std::uint32_t handshake_timeout_ms = 5000) {
    etg::CollectorConfig c = RunningCollector::make_config(etg::Proto::Tcp, 0, etg::CollectorConfig{}.max_ahead);
    c.tls = context(Role::Server, server);
    c.tls_handshake_timeout_ms = handshake_timeout_ms;
    return c;
}

etg::GatewayConfig tls_gateway_config(std::uint16_t port, const etg::tls::Files& client, std::uint16_t device_id) {
    etg::GatewayConfig c = base_config(etg::Proto::Tcp, port);
    c.device_id = device_id;
    c.tls = context(Role::Client, client);
    return c;
}

// Runs a gateway that the collector is expected to refuse: it keeps
// retrying for `ms`, then stops. Returns its stats.
etg::GatewayStats run_refused(etg::GatewayConfig cfg, std::chrono::milliseconds ms = 600ms) {
    cfg.rate_hz = 10000;
    cfg.max_readings = 2000;
    cfg.backoff_initial_ms = 20;
    cfg.backoff_max_ms = 50;
    cfg.connect_timeout_ms = 500;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();
    std::this_thread::sleep_for(ms);
    gw->stop(0);
    return gw->stats();
}

}  // namespace

// ---- Certificates and contexts -------------------------------------------------

TEST(Tls, DeviceIdComesFromTheCertificateCommonName) {
    TestPki pki;
    std::string err;
    EXPECT_EQ(etg::tls::device_id_from_cert_file(pki.device(7).cert, &err), 7);
    EXPECT_EQ(etg::tls::device_id_from_cert_file(pki.device(0).cert, &err), 0);
    EXPECT_EQ(etg::tls::device_id_from_cert_file(pki.device(65535).cert, &err), 65535);
    EXPECT_EQ(etg::tls::device_id_from_cert_file(pki.collector().cert, &err), -1);
    // Only one spelling per device id, and only ids that fit the protocol.
    for (const char* cn : {"etg-device-007", "etg-device-65536", "etg-device-", "etg-device-1x", "device-1",
                           "etg-device--1"}) {
        const auto f = pki.issue("odd", {CertSpec::Kind::Client, cn, {}});
        EXPECT_EQ(etg::tls::device_id_from_cert_file(f.cert, &err), -1) << cn;
    }
}

TEST(Tls, ContextCreationReportsWhatIsWrong) {
    TestPki pki;
    std::string err;
    etg::tls::Files f = pki.device(1);

    auto missing = f;
    missing.cert = pki.path("nope.crt");
    EXPECT_EQ(etg::tls::Context::create(Role::Client, missing, &err), nullptr);
    EXPECT_NE(err.find("cannot load certificate"), std::string::npos) << err;

    auto mismatched = f;
    mismatched.key = pki.device(2).key;  // someone else's key
    EXPECT_EQ(etg::tls::Context::create(Role::Client, mismatched, &err), nullptr);
    EXPECT_NE(err.find("does not match"), std::string::npos) << err;

    EXPECT_EQ(etg::tls::Context::create(Role::Client, etg::tls::Files{}, &err), nullptr);
    EXPECT_NE(context(Role::Client, f), nullptr);
}

TEST(Tls, RefusesAPrivateKeyOthersCanRead) {
    // Like the UDP keys: a private key other users can read is refused.
    TestPki pki;
    const etg::tls::Files f = pki.device(1);
    for (const mode_t mode : {0644, 0640, 0604, 0620}) {
        ::chmod(f.key.c_str(), mode);
        std::string err;
        EXPECT_EQ(etg::tls::Context::create(Role::Client, f, &err), nullptr) << std::oct << mode;
        EXPECT_NE(err.find("chmod 600"), std::string::npos) << err;
    }
    ::chmod(f.key.c_str(), 0600);
    EXPECT_NE(context(Role::Client, f), nullptr);
}

// ---- Delivery over TLS -------------------------------------------------------

TEST(TlsEndToEnd, DeliversEveryRecordExactlyOnce) {
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    auto cfg = tls_gateway_config(col.port(), pki.device(3), 3);
    cfg.rate_hz = 0;
    cfg.max_readings = 50000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    ASSERT_TRUE(col.wait_records(50000));

    const auto c = col.stats();
    const auto g = gw->stats();
    EXPECT_EQ(c.records, 50000u);
    EXPECT_EQ(c.duplicate_frames, 0u);
    EXPECT_EQ(c.missing_frames, 0u);
    EXPECT_EQ(c.crc_errors, 0u);
    EXPECT_EQ(c.tls_handshakes, 1u);
    EXPECT_EQ(c.tls_handshake_failures, 0u);
    EXPECT_EQ(g.tls_handshakes, 1u);
    EXPECT_EQ(g.tls_failures, 0u);
    EXPECT_GT(g.acks_received, 0u);
    RecordProperty("handshake_us", std::to_string(g.tls_handshake_us_max));
}

TEST(TlsEndToEnd, CorruptedFramesAreRecoveredByNack) {
    // Corruption is injected into the frame before encryption, so TLS
    // carries it intact; the collector's CRC catches it and NACKs, as on
    // plaintext. (Corruption of the TLS records themselves is caught by
    // TLS's own authentication and ends the connection: see the chaos test.)
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    auto cfg = tls_gateway_config(col.port(), pki.device(3), 3);
    cfg.rate_hz = 0;
    cfg.max_readings = 20000;
    cfg.inject_corrupt_rate = 0.05;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    ASSERT_TRUE(col.wait_records(20000));

    const auto g = gw->stats();
    const auto c = col.stats();
    ASSERT_GT(g.injected_corruptions, 0u);
    EXPECT_EQ(c.records, 20000u);
    EXPECT_EQ(c.missing_frames, 0u);
    EXPECT_EQ(c.crc_errors, g.injected_corruptions);
    EXPECT_EQ(g.nack_resends, g.injected_corruptions);
}

TEST(TlsEndToEnd, CollectorRestartLosesNothing) {
    TestPki pki;
    const auto server = pki.collector();
    auto first = std::make_unique<RunningCollector>(tls_collector_config(server));
    const std::uint16_t port = first->port();
    auto cfg = tls_gateway_config(port, pki.device(3), 3);
    cfg.rate_hz = 20000;
    cfg.max_readings = 30000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();

    ASSERT_TRUE(first->wait_records(2000));
    first->shutdown();
    const auto a = first->stats();
    first.reset();
    std::this_thread::sleep_for(150ms);

    auto second_cfg = tls_collector_config(server);
    second_cfg.port = port;
    RunningCollector second(second_cfg);
    ASSERT_TRUE(wait_until([&] { return gw->finished(); }, 10000ms));
    gw->stop();
    std::this_thread::sleep_for(100ms);
    const auto b = second.stats();
    const auto g = gw->stats();

    EXPECT_GE(g.reconnects, 1u);
    EXPECT_GE(g.tls_handshakes, 2u);  // a fresh handshake with the new collector
    EXPECT_GE(a.records + b.records, g.produced);
    EXPECT_LE(a.records + b.records, g.produced + etg::kRetransmitFrames * etg::proto::kMaxRecords);
}

TEST(TlsChaos, RepeatedResetsLoseNothing) {
    // The proxy aborts connections mid-stream, often in the middle of a TLS
    // record. Each reconnect is a full handshake, then the window resends.
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    etg::ChaosConfig pc;
    pc.proto = etg::Proto::Tcp;
    pc.upstream_port = col.port();
    pc.reset_every_ms = 200;
    pc.seed = 7;
    RunningProxy proxy(pc);
    auto cfg = tls_gateway_config(proxy.port(), pki.device(3), 3);
    cfg.rate_hz = 50000;
    cfg.max_readings = 100000;
    cfg.overflow = etg::OverflowPolicy::Block;
    cfg.backoff_initial_ms = 10;
    cfg.backoff_max_ms = 50;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    std::this_thread::sleep_for(200ms);

    const auto g = gw->stats();
    const auto c = col.stats();
    ASSERT_GE(proxy.stats().resets, 3u);
    EXPECT_EQ(c.records, 100000u);
    EXPECT_EQ(c.missing_frames, 0u);
    EXPECT_GE(g.tls_handshakes, 4u);
    EXPECT_EQ(c.identity_violations, 0u);
    RecordProperty("resets", std::to_string(proxy.stats().resets));
    RecordProperty("handshakes", std::to_string(g.tls_handshakes));
}

// ---- Who gets refused ----------------------------------------------------------

TEST(TlsRejects, GatewayCertificateFromAnotherCa) {
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    Issuer rogue = pki.make_ca("rogue-ca", "rogue CA");
    auto files = pki.issue("rogue-device", {CertSpec::Kind::Client, "etg-device-3", {}}, &rogue);
    files.ca = pki.ca_file();  // it trusts the real collector; the collector doesn't trust it
    run_refused(tls_gateway_config(col.port(), files, 3));

    const auto c = col.stats();
    EXPECT_EQ(c.records, 0u);
    EXPECT_EQ(c.tls_handshakes, 0u);
    EXPECT_GE(c.tls_handshake_failures, 1u);
    EXPECT_NE(c.last_tls_error.find("certificate verify failed"), std::string::npos) << c.last_tls_error;
}

TEST(TlsRejects, ExpiredDeviceCertificate) {
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    auto files = pki.issue("expired", {CertSpec::Kind::Client, "etg-device-3", {}, -2 * 86400, -86400});
    run_refused(tls_gateway_config(col.port(), files, 3));

    const auto c = col.stats();
    EXPECT_EQ(c.records, 0u);
    EXPECT_GE(c.tls_handshake_failures, 1u);
    EXPECT_NE(c.last_tls_error.find("expired"), std::string::npos) << c.last_tls_error;
}

TEST(TlsRejects, CertificateWithoutDeviceId) {
    // Signed by the right CA, but its CN doesn't name a device, so the
    // collector can't tell which device's data it may carry.
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    auto files = pki.issue("anon", {CertSpec::Kind::Client, "some laptop", {}});
    run_refused(tls_gateway_config(col.port(), files, 3));

    const auto c = col.stats();
    EXPECT_EQ(c.records, 0u);
    EXPECT_EQ(c.tls_handshakes, 0u);
    EXPECT_GE(c.tls_handshake_failures, 1u);
    EXPECT_NE(c.last_tls_error.find("CN"), std::string::npos) << c.last_tls_error;
}

TEST(TlsRejects, DeviceSendingAsAnotherDevice) {
    // Device 7's certificate, but frames claim device 3: a compromised or
    // misconfigured device trying to write someone else's data.
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    run_refused(tls_gateway_config(col.port(), pki.device(7), 3));

    const auto c = col.stats();
    EXPECT_EQ(c.records, 0u);
    EXPECT_GE(c.tls_handshakes, 1u);  // the certificate itself is fine
    EXPECT_GE(c.identity_violations, 1u);
    EXPECT_NE(c.last_tls_error.find("authenticated as device 7"), std::string::npos) << c.last_tls_error;
}

TEST(TlsRejects, ClientWithoutCertificate) {
    // A raw TLS client that trusts the collector but presents no certificate.
    TestPki pki;
    const auto server = pki.collector();
    RunningCollector col(tls_collector_config(server));

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_load_verify_locations(ctx, pki.ca_file().c_str(), nullptr);
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(col.port());
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr), 0);
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    SSL_connect(ssl);  // TLS 1.3: the server decides after the client's flight
    const char junk[] = "hello";
    SSL_write(ssl, junk, sizeof junk);
    char buf[16];
    SSL_read(ssl, buf, sizeof buf);  // receives the alert
    ERR_clear_error();

    ASSERT_TRUE(wait_until([&] { return col.stats().tls_handshake_failures >= 1; }, 3000ms));
    SSL_free(ssl);
    ::close(fd);
    SSL_CTX_free(ctx);
    const auto c = col.stats();
    EXPECT_EQ(c.tls_handshakes, 0u);
    EXPECT_EQ(c.bytes_received, 0u);
    // Refused by the handshake itself, not only by the later device-id check
    // (which would also catch it: no certificate, no CN).
    EXPECT_NE(c.last_tls_error.find("TLS handshake failed"), std::string::npos) << c.last_tls_error;
    EXPECT_NE(c.last_tls_error.find("peer did not return a certificate"), std::string::npos) << c.last_tls_error;
}

TEST(TlsRejects, ClientLimitedToTls12) {
    // Downgrade: a client with a valid device certificate that only speaks
    // TLS 1.2 must be refused. The contexts allow TLS 1.3 and nothing older.
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    const auto device = pki.device(3);

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_load_verify_locations(ctx, pki.ca_file().c_str(), nullptr);
    SSL_CTX_use_certificate_file(ctx, device.cert.c_str(), SSL_FILETYPE_PEM);
    SSL_CTX_use_PrivateKey_file(ctx, device.key.c_str(), SSL_FILETYPE_PEM);
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(col.port());
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr), 0);
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    EXPECT_NE(SSL_connect(ssl), 1) << "a TLS 1.2 handshake succeeded";
    ERR_clear_error();

    ASSERT_TRUE(wait_until([&] { return col.stats().tls_handshake_failures >= 1; }, 3000ms));
    SSL_free(ssl);
    ::close(fd);
    SSL_CTX_free(ctx);
    const auto c = col.stats();
    EXPECT_EQ(c.tls_handshakes, 0u);
    EXPECT_NE(c.last_tls_error.find("unsupported protocol"), std::string::npos) << c.last_tls_error;
}

TEST(TlsRejects, PlaintextGatewayToTlsCollector) {
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    run_refused(base_config(etg::Proto::Tcp, col.port()));

    const auto c = col.stats();
    EXPECT_EQ(c.records, 0u);
    EXPECT_EQ(c.bytes_received, 0u);  // nothing reaches the frame decoder
    EXPECT_GE(c.tls_handshake_failures, 1u);
}

TEST(TlsRejects, CollectorCertificateFromAnotherCa) {
    TestPki pki;
    Issuer rogue = pki.make_ca("rogue-ca", "rogue CA");
    auto server = pki.issue("rogue-collector", {CertSpec::Kind::Server, "evil", {"IP:127.0.0.1"}}, &rogue);
    server.ca = pki.ca_file();
    RunningCollector col(tls_collector_config(server));
    etg::GatewayConfig cfg = tls_gateway_config(col.port(), pki.device(3), 3);
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();
    ASSERT_TRUE(wait_until([&] { return gw->stats().tls_failures >= 1; }, 3000ms));
    const std::string why = gw->last_tls_error();
    gw->stop(0);

    EXPECT_EQ(gw->stats().tls_handshakes, 0u);
    EXPECT_EQ(gw->stats().records_sent, 0u);  // nothing sent to an impostor
    EXPECT_EQ(col.stats().records, 0u);
    EXPECT_NE(why.find("certificate verify failed"), std::string::npos) << why;
}

TEST(TlsRejects, CollectorCertificateForAnotherAddress) {
    // A genuine certificate from the right CA, but for a different server.
    TestPki pki;
    auto server = pki.issue("elsewhere", {CertSpec::Kind::Server, "etg collector", {"IP:10.0.0.1", "DNS:other"}});
    RunningCollector col(tls_collector_config(server));
    auto gw = std::make_unique<etg::Gateway>(tls_gateway_config(col.port(), pki.device(3), 3));
    gw->start();
    ASSERT_TRUE(wait_until([&] { return gw->stats().tls_failures >= 1; }, 3000ms));
    const std::string why = gw->last_tls_error();
    gw->stop(0);

    EXPECT_EQ(gw->stats().records_sent, 0u);
    EXPECT_NE(why.find("mismatch"), std::string::npos) << why;
}

TEST(TlsRejects, DeviceCertificateCannotImpersonateTheCollector) {
    // A stolen device key must not let an attacker run a fake collector:
    // device certificates are only valid for TLS clients.
    TestPki pki;
    auto stolen = pki.issue("stolen", {CertSpec::Kind::Client, "etg-device-9", {"IP:127.0.0.1"}});
    RunningCollector col(tls_collector_config(stolen));
    auto gw = std::make_unique<etg::Gateway>(tls_gateway_config(col.port(), pki.device(3), 3));
    gw->start();
    ASSERT_TRUE(wait_until([&] { return gw->stats().tls_failures >= 1; }, 3000ms));
    const std::string why = gw->last_tls_error();
    gw->stop(0);

    EXPECT_EQ(gw->stats().records_sent, 0u);
    EXPECT_NE(why.find("purpose"), std::string::npos) << why;
}

TEST(TlsRejects, TlsGatewayToPlaintextCollector) {
    RunningCollector col(etg::Proto::Tcp);
    TestPki pki;
    const auto g = run_refused(tls_gateway_config(col.port(), pki.device(3), 3));
    EXPECT_EQ(g.tls_handshakes, 0u);
    EXPECT_GE(g.tls_failures, 1u);
    EXPECT_EQ(g.records_sent, 0u);
    EXPECT_EQ(col.stats().records, 0u);
}

// ---- The collector stays available -------------------------------------------

TEST(TlsCollector, SilentConnectionsTimeOutWithoutBlockingOthers) {
    // Handshakes run inside the collector's poll loop. A client that
    // connects and says nothing must not hold up anyone else, and is
    // dropped when the handshake timeout passes.
    //
    // No stopwatch: the proof is the order of events. If the collector were
    // stuck on an idle handshake, the real gateway would only get through
    // after a timeout fired. So when its data has all arrived, no idle
    // connection may have timed out yet. (A wall-clock limit here failed
    // under valgrind, where the same work takes several times longer.)
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector(), 3000));
    int idle[3];
    for (int& fd : idle) {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(col.port());
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr), 0);
    }

    auto cfg = tls_gateway_config(col.port(), pki.device(3), 3);
    cfg.rate_hz = 0;
    cfg.max_readings = 20000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    ASSERT_TRUE(col.wait_records(20000));
    const auto delivered = col.stats();
    EXPECT_EQ(delivered.tls_handshake_timeouts, 0u) << "the real gateway only got through after an idle "
                                                       "connection timed out: they held it up";
    EXPECT_EQ(delivered.tls_handshakes, 1u);

    ASSERT_TRUE(wait_until([&] { return col.stats().tls_handshake_timeouts >= 3; }, 10000ms));
    for (int fd : idle) ::close(fd);
    const auto c = col.stats();
    EXPECT_EQ(c.tls_handshake_timeouts, 3u);
    EXPECT_EQ(c.records, 20000u);
}

// The load generator's TLS mode: every simulated device authenticates with
// its own certificate, and the collector attributes data by that identity.
TEST(TlsCollector, LoadGeneratorDevicesEachAuthenticate) {
    TestPki pki;
    RunningCollector col(tls_collector_config(pki.collector()));
    for (int id = 1; id <= 8; ++id) pki.device(id);  // device-<id>.crt/.key next to ca.crt

    etg::LoadGenConfig cfg;
    cfg.port = col.port();
    cfg.devices = 8;
    cfg.first_device_id = 1;
    cfg.rate_hz = 200;
    cfg.duration_s = 0.5;
    cfg.tls_dir = pki.dir();
    etg::LoadGen gen(cfg);
    std::atomic<bool> stop{false};
    std::string err;
    ASSERT_TRUE(gen.run(stop, &err)) << err;
    const etg::LoadGenStats s = gen.stats();
    EXPECT_EQ(s.devices_connected, 8u);
    ASSERT_TRUE(col.wait_records(s.records_sent));
    const auto c = col.stats();
    EXPECT_EQ(c.records, s.records_sent);
    EXPECT_EQ(c.tls_handshakes, 8u);
    EXPECT_EQ(c.identity_violations, 0u);
    EXPECT_EQ(col.collector().devices().size(), 8u);
}
