// Prometheus metrics: the text format is valid, the numbers add up, and the
// HTTP server can't be tied up by a client that never finishes its request.
#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <thread>

#include "e2e_helpers.hpp"
#include "etg/clock.hpp"
#include "etg/metrics.hpp"

using namespace etg_test;
using namespace std::chrono_literals;

namespace {

// ---- A checker for the Prometheus text exposition format (0.0.4) -------------

struct Series {
    std::string name;
    std::map<std::string, std::string> labels;
    double value;
};

struct Parsed {
    std::vector<Series> series;
    std::map<std::string, std::string> types;  // family -> counter/gauge/histogram
};

// Fails the current test with a message for anything the format forbids.
Parsed parse_exposition(const std::string& text) {
    static const std::regex kName("[a-zA-Z_:][a-zA-Z0-9_:]*");
    static const std::regex kLabel("([a-zA-Z_][a-zA-Z0-9_]*)=\"((?:[^\"\\\\\\n]|\\\\.)*)\"");
    Parsed p;
    std::set<std::string> helped, seen_series;
    std::istringstream in(text);
    std::string line;
    int n = 0;
    while (std::getline(in, line)) {
        ++n;
        if (line.empty()) continue;
        if (line.rfind("# HELP ", 0) == 0 || line.rfind("# TYPE ", 0) == 0) {
            std::istringstream f(line.substr(7));
            std::string name, rest;
            f >> name >> rest;
            EXPECT_TRUE(std::regex_match(name, kName)) << "line " << n << ": bad name " << name;
            if (line[2] == 'H') {
                helped.insert(name);
            } else {
                EXPECT_TRUE(rest == "counter" || rest == "gauge" || rest == "histogram") << "line " << n;
                EXPECT_EQ(p.types.count(name), 0u) << "line " << n << ": TYPE twice for " << name;
                EXPECT_TRUE(helped.count(name)) << "line " << n << ": TYPE before HELP for " << name;
                p.types[name] = rest;
            }
            continue;
        }
        EXPECT_NE(line[0], '#') << "line " << n << ": unknown comment";
        Series s;
        const auto brace = line.find('{');
        const auto space = line.rfind(' ');
        s.name = line.substr(0, brace != std::string::npos ? brace : space);
        EXPECT_TRUE(std::regex_match(s.name, kName)) << "line " << n << ": bad name " << s.name;
        std::string labels;
        if (brace != std::string::npos) {
            const auto close = line.rfind('}');
            labels = line.substr(brace + 1, close - brace - 1);
            for (std::sregex_iterator it(labels.begin(), labels.end(), kLabel), end; it != end; ++it) {
                s.labels[(*it)[1]] = (*it)[2];
            }
            // Everything between the braces must be well-formed pairs.
            const std::string rebuilt = std::regex_replace(labels, kLabel, "");
            EXPECT_TRUE(std::regex_match(rebuilt, std::regex(",*"))) << "line " << n << ": bad labels " << labels;
        }
        const std::string num = line.substr(space + 1);
        char* end = nullptr;
        s.value = std::strtod(num.c_str(), &end);
        EXPECT_TRUE(*end == '\0' || num == "+Inf") << "line " << n << ": bad value " << num;

        // Which family does it belong to (histograms add suffixes)?
        std::string family = s.name;
        for (const char* suffix : {"_bucket", "_sum", "_count"}) {
            const std::string sfx = suffix;
            const std::string base = s.name.size() > sfx.size() ? s.name.substr(0, s.name.size() - sfx.size()) : "";
            if (!base.empty() && s.name.compare(s.name.size() - sfx.size(), sfx.size(), sfx) == 0 &&
                p.types.count(base) && p.types[base] == "histogram") {
                family = base;
            }
        }
        EXPECT_TRUE(p.types.count(family)) << "line " << n << ": no TYPE for " << s.name;
        if (p.types[family] == "counter") {
            EXPECT_EQ(s.name.substr(s.name.size() - 6), "_total") << "line " << n << ": counter not named _total";
            EXPECT_GE(s.value, 0) << "line " << n;
        }
        EXPECT_TRUE(seen_series.insert(s.name + "{" + labels + "}").second) << "line " << n << ": duplicate series";
        p.series.push_back(std::move(s));
    }
    return p;
}

double value_of(const Parsed& p, const std::string& name, const std::map<std::string, std::string>& labels = {}) {
    for (const Series& s : p.series) {
        if (s.name == name && s.labels == labels) return s.value;
    }
    ADD_FAILURE() << "no series " << name;
    return -1;
}

std::vector<const Series*> all_of(const Parsed& p, const std::string& name) {
    std::vector<const Series*> out;
    for (const Series& s : p.series) {
        if (s.name == name) out.push_back(&s);
    }
    return out;
}

void check_histogram(const Parsed& p, const std::string& name) {
    double prev = 0, inf = -1;
    for (const Series* s : all_of(p, name + "_bucket")) {
        EXPECT_GE(s->value, prev) << "buckets must not decrease (le=" << s->labels.at("le") << ")";
        prev = s->value;
        if (s->labels.at("le") == "+Inf") inf = s->value;
    }
    EXPECT_EQ(inf, value_of(p, name + "_count")) << "+Inf bucket must equal the count";
}

// One HTTP request; returns the status line and body.
std::pair<std::string, std::string> http(std::uint16_t port, const std::string& request) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    // If the server gets stuck, fail instead of hanging the test run.
    timeval tv{10, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
        ::close(fd);
        return {"connect failed", ""};
    }
    ::send(fd, request.data(), request.size(), 0);
    std::string resp;
    char buf[4096];
    for (ssize_t n; (n = ::recv(fd, buf, sizeof buf, 0)) > 0;) resp.append(buf, static_cast<std::size_t>(n));
    ::close(fd);
    const auto eol = resp.find("\r\n");
    const auto body = resp.find("\r\n\r\n");
    return {resp.substr(0, eol), body == std::string::npos ? "" : resp.substr(body + 4)};
}

std::string get(std::uint16_t port, const std::string& path) {
    return http(port, "GET " + path + " HTTP/1.1\r\nHost: x\r\n\r\n").second;
}

}  // namespace

// ---- Rendering ------------------------------------------------------------------

TEST(Metrics, RenderedSnapshotIsValidAndExact) {
    etg::metrics::Snapshot s;
    s.stats.records = 640;
    s.stats.frames_ok = 10;
    s.stats.missing_frames = 3;
    s.stats.tls_handshakes = 2;
    s.stats.latency.count = 640;
    s.stats.latency.sum_us = 64000;
    s.latency_buckets = {0, 10, 100, 300, 600, 640, 640, 640, 640, 640, 640};
    s.tls = true;
    s.uptime_s = 12.5;
    s.now_us = 5'000'000;
    etg::DeviceStats d1;
    d1.records = 384;
    d1.frames = 6;
    d1.missing_frames = 3;
    d1.last_seen_us = 4'750'000;
    d1.sensors.resize(3);
    d1.sensors[0] = {true, etg::proto::SensorKind::Temperature, 24.5f};
    d1.sensors[2] = {true, etg::proto::SensorKind::Humidity, 51.25f};  // sensor 1 never seen
    etg::DeviceStats d2;
    d2.records = 256;
    d2.frames = 4;
    d2.last_seen_us = 5'000'000;
    s.devices = {{1, d1}, {2, d2}};

    const std::string text = etg::metrics::render(s);
    const Parsed p = parse_exposition(text);
    EXPECT_EQ(value_of(p, "etg_collector_records_total"), 640);
    EXPECT_EQ(value_of(p, "etg_collector_info", {{"proto", "tcp"}, {"tls", "true"}, {"udp_auth", "false"}}), 1);
    EXPECT_EQ(value_of(p, "etg_collector_uptime_seconds"), 12.5);
    EXPECT_EQ(value_of(p, "etg_device_records_total", {{"device", "1"}}), 384);
    EXPECT_EQ(value_of(p, "etg_device_records_total", {{"device", "2"}}), 256);
    EXPECT_EQ(value_of(p, "etg_device_missing_frames_total", {{"device", "1"}}), 3);
    EXPECT_EQ(value_of(p, "etg_device_last_seen_seconds", {{"device", "1"}}), 0.25);
    EXPECT_EQ(value_of(p, "etg_sensor_value", {{"device", "1"}, {"sensor", "0"}, {"kind", "temperature"}}), 24.5);
    EXPECT_EQ(value_of(p, "etg_sensor_value", {{"device", "1"}, {"sensor", "2"}, {"kind", "humidity"}}), 51.25);
    EXPECT_EQ(all_of(p, "etg_sensor_value").size(), 2u) << "an unseen sensor must not be reported";
    EXPECT_EQ(value_of(p, "etg_collector_latency_microseconds_bucket", {{"le", "250"}}), 100);
    EXPECT_EQ(value_of(p, "etg_collector_latency_microseconds_sum"), 64000);
    check_histogram(p, "etg_collector_latency_microseconds");
    EXPECT_EQ(text.find("etg_mqtt_"), std::string::npos) << "no MQTT metrics without a bridge";

    s.mqtt = etg::MqttBridgeStats{};
    s.mqtt->published = 9;
    const Parsed with_mqtt = parse_exposition(etg::metrics::render(s));
    EXPECT_EQ(value_of(with_mqtt, "etg_mqtt_published_total"), 9);
}

TEST(Metrics, EmptyCollectorStillRendersValidOutput) {
    etg::metrics::Snapshot s;
    s.latency_buckets.assign(etg::latency_bucket_bounds_us().size(), 0);
    const Parsed p = parse_exposition(etg::metrics::render(s));
    EXPECT_EQ(value_of(p, "etg_collector_records_total"), 0);
    check_histogram(p, "etg_collector_latency_microseconds");
}

// ---- Live numbers ---------------------------------------------------------------

TEST(Metrics, LiveScrapeAddsUpAcrossDevices) {
    // Three devices into one collector. Per-device counts must add up to the
    // totals, and the latest sensor values must be real readings.
    RunningCollector col(etg::Proto::Tcp);
    std::vector<std::unique_ptr<etg::Gateway>> gws;
    for (std::uint16_t dev = 1; dev <= 3; ++dev) {
        auto cfg = base_config(etg::Proto::Tcp, col.port());
        cfg.device_id = dev;
        cfg.rate_hz = 5000;
        cfg.max_readings = 2000u * dev;
        gws.push_back(std::make_unique<etg::Gateway>(cfg));
    }
    for (auto& g : gws) g->start();
    for (auto& g : gws) ASSERT_TRUE(wait_until([&] { return g->finished(); }, 10000ms));
    ASSERT_TRUE(col.wait_records(2000 + 4000 + 6000));

    etg::metrics::Snapshot s;
    s.stats = col.collector().stats();
    s.devices = col.collector().devices();
    s.latency_buckets = col.collector().latency_buckets();
    s.now_us = etg::now_us();
    const Parsed p = parse_exposition(etg::metrics::render(s));

    double records = 0, frames = 0, missing = 0;
    for (std::uint16_t dev = 1; dev <= 3; ++dev) {
        const std::map<std::string, std::string> l{{"device", std::to_string(dev)}};
        EXPECT_EQ(value_of(p, "etg_device_records_total", l), 2000.0 * dev);
        records += value_of(p, "etg_device_records_total", l);
        frames += value_of(p, "etg_device_frames_total", l);
        missing += value_of(p, "etg_device_missing_frames_total", l);
    }
    EXPECT_EQ(records, value_of(p, "etg_collector_records_total"));
    EXPECT_EQ(frames, value_of(p, "etg_collector_frames_total"));
    EXPECT_EQ(missing, value_of(p, "etg_collector_missing_frames_total"));
    check_histogram(p, "etg_collector_latency_microseconds");
    EXPECT_EQ(value_of(p, "etg_collector_latency_microseconds_count"), 12000);

    // The simulated temperature is 25 +/- 5 C plus a little noise.
    const auto temps = all_of(p, "etg_sensor_value");
    int temperature_series = 0;
    for (const Series* t : temps) {
        if (t->labels.at("kind") != "temperature") continue;
        ++temperature_series;
        EXPECT_GT(t->value, 15.0);
        EXPECT_LT(t->value, 35.0);
    }
    EXPECT_GE(temperature_series, 3) << "at least one temperature sensor per device";
}

TEST(Metrics, GapsAreAttributedToTheDeviceThatHadThem) {
    // Device 1 loses 10% of its UDP frames; device 2 loses none.
    RunningCollector col(etg::Proto::Udp);
    auto lossy = base_config(etg::Proto::Udp, col.port());
    lossy.device_id = 1;
    lossy.rate_hz = 20000;
    lossy.max_readings = 20000;
    lossy.inject_drop_rate = 0.10;
    auto clean = lossy;
    clean.device_id = 2;
    clean.inject_drop_rate = 0;
    auto g1 = std::make_unique<etg::Gateway>(lossy);
    auto g2 = std::make_unique<etg::Gateway>(clean);
    g1->start();
    g2->start();
    ASSERT_TRUE(wait_until([&] { return g1->finished() && g2->finished(); }, 10000ms));
    std::this_thread::sleep_for(200ms);

    const auto devices = col.collector().devices();
    const auto total = col.collector().stats();
    ASSERT_GT(g1->stats().injected_drops, 0u);
    EXPECT_EQ(devices.at(2).missing_frames, 0u);
    EXPECT_GT(devices.at(1).missing_frames, 0u);
    EXPECT_EQ(devices.at(1).missing_frames + devices.at(2).missing_frames, total.missing_frames);
}

// ---- The HTTP server ------------------------------------------------------------

TEST(MetricsHttp, ScrapingInATightLoopRendersAtMostOncePerInterval) {
    // Each render briefly holds the collector's lock, so a client scraping
    // nonstop must not cost more than one render per interval.
    std::atomic<int> calls{0};
    etg::metrics::HttpServer server(
        "127.0.0.1", 0, [&] { return "etg_x_total " + std::to_string(++calls) + "\n"; }, 300ms);
    std::string err;
    ASSERT_TRUE(server.start(&err)) << err;
    const auto t0 = std::chrono::steady_clock::now();
    int scrapes = 0;
    std::string first, last;
    while (std::chrono::steady_clock::now() - t0 < 1000ms) {
        last = get(server.port(), "/metrics");
        if (scrapes++ == 0) first = last;
    }
    EXPECT_GT(scrapes, 20) << "the loop should scrape far faster than the interval";
    EXPECT_GE(calls.load(), 3);
    EXPECT_LE(calls.load(), 5) << calls.load() << " renders for " << scrapes << " scrapes in 1 s";
    EXPECT_EQ(server.renders(), static_cast<std::uint64_t>(calls.load()));
    EXPECT_NE(first, last) << "the cached body must be refreshed after the interval";
}

TEST(MetricsHttp, ServesMetricsAndRejectsEverythingElse) {
    etg::metrics::HttpServer server("127.0.0.1", 0, [] { return std::string("etg_x_total 1\n"); });
    std::string err;
    ASSERT_TRUE(server.start(&err)) << err;
    const auto [status, body] = http(server.port(), "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
    EXPECT_EQ(status, "HTTP/1.1 200 OK");
    EXPECT_EQ(body, "etg_x_total 1\n");
    EXPECT_EQ(http(server.port(), "GET /metrics?x=1 HTTP/1.1\r\n\r\n").first, "HTTP/1.1 200 OK");
    EXPECT_EQ(http(server.port(), "GET / HTTP/1.1\r\n\r\n").first, "HTTP/1.1 200 OK");
    EXPECT_EQ(http(server.port(), "GET /metricsx HTTP/1.1\r\n\r\n").first, "HTTP/1.1 404 Not Found");
    EXPECT_EQ(http(server.port(), "GET /../etc/passwd HTTP/1.1\r\n\r\n").first, "HTTP/1.1 404 Not Found");
    EXPECT_EQ(http(server.port(), "POST /metrics HTTP/1.1\r\n\r\n").first, "HTTP/1.1 405 Method Not Allowed");
    EXPECT_EQ(server.requests(), 6u);
}

TEST(MetricsHttp, SilentClientIsDroppedAndOthersAreServed) {
    etg::metrics::HttpServer server("127.0.0.1", 0, [] { return std::string("etg_x_total 1\n"); });
    std::string err;
    ASSERT_TRUE(server.start(&err)) << err;
    // Connect and say nothing: the server must give up on it. (Timeouts on
    // this side too, so a server that doesn't fails the test, not hangs it.)
    const int silent = ::socket(AF_INET, SOCK_STREAM, 0);
    timeval tv{10, 0};
    ::setsockopt(silent, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(server.port());
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::connect(silent, reinterpret_cast<sockaddr*>(&a), sizeof a), 0);
    std::this_thread::sleep_for(50ms);

    // A real scrape is served once the silent client times out.
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_EQ(get(server.port(), "/metrics"), "etg_x_total 1\n");
    EXPECT_LT(std::chrono::steady_clock::now() - t0,
              std::chrono::milliseconds(etg::metrics::HttpServer::kReadTimeoutMs) + 3s);
    char c;
    EXPECT_EQ(::recv(silent, &c, 1, 0), 0) << "the silent client should have been disconnected";
    ::close(silent);  // also frees a server that is (wrongly) still waiting on it

    // And stop() doesn't hang.
    const auto t1 = std::chrono::steady_clock::now();
    server.stop();
    EXPECT_LT(std::chrono::steady_clock::now() - t1, 2s);
}

TEST(MetricsHttp, RefusesABadBindAddress) {
    etg::metrics::HttpServer server("not-an-address", 0, [] { return std::string(); });
    std::string err;
    EXPECT_FALSE(server.start(&err));
    EXPECT_NE(err.find("not-an-address"), std::string::npos) << err;
}
