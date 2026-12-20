// Prometheus metrics for the collector: rendering, and a minimal HTTP server.
//
// The server answers GET /metrics with the text exposition format. It runs
// on its own thread, one request at a time with a read timeout. Taking a
// snapshot briefly holds the collector's lock, so the body is rendered at
// most once per min_render_interval and cached in between: scraping in a
// tight loop costs the collector no more than one snapshot per interval.
// It binds to 127.0.0.1 unless told otherwise: the numbers include device
// ids and live sensor values.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "etg/collector.hpp"
#include "etg/mqtt_bridge.hpp"

namespace etg::metrics {

// Everything one scrape reports, taken at one moment.
struct Snapshot {
    CollectorStats stats;
    std::map<std::uint16_t, DeviceStats> devices;
    std::vector<std::uint64_t> latency_buckets;  // cumulative, at latency_bucket_bounds_us()
    std::optional<MqttBridgeStats> mqtt;
    std::string proto = "tcp";
    bool tls = false;
    bool udp_auth = false;
    double uptime_s = 0;
    std::uint64_t now_us = 0;  // steady clock, to turn last_seen_us into an age
};

// Prometheus text exposition format, version 0.0.4.
std::string render(const Snapshot& s);

class HttpServer {
public:
    using Handler = std::function<std::string()>;  // returns the /metrics body

    HttpServer(std::string bind, std::uint16_t port, Handler handler,
               std::chrono::milliseconds min_render_interval = std::chrono::milliseconds(1000));
    ~HttpServer();
    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    // Binds and starts serving. Port 0 picks a free one (see port()).
    bool start(std::string* err);
    void stop();
    std::uint16_t port() const noexcept { return port_; }
    std::uint64_t requests() const noexcept { return requests_.load(); }
    std::uint64_t renders() const noexcept { return renders_.load(); }

    // How long one client may take to send its request before it's dropped.
    static constexpr int kReadTimeoutMs = 2000;

private:
    void serve();
    void handle(int fd);

    std::string bind_;
    std::uint16_t port_;
    Handler handler_;
    std::chrono::milliseconds min_render_interval_;
    std::string cached_;  // only touched by the server thread
    std::chrono::steady_clock::time_point cached_at_{};
    bool have_cache_ = false;
    int listen_fd_ = -1;
    std::atomic<bool> stop_{false};
    std::atomic<std::uint64_t> requests_{0}, renders_{0};
    std::thread thread_;
};

}  // namespace etg::metrics
