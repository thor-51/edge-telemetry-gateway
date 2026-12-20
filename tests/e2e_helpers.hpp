// Shared harness for the end-to-end and chaos tests: a collector (and a
// chaos proxy) running on background threads, plus small wait helpers.
#pragma once

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <stdexcept>
#include <string>
#include <thread>

#include "etg/chaos_proxy.hpp"
#include "etg/collector.hpp"
#include "etg/gateway.hpp"
#include "etg/mqtt_bridge.hpp"

namespace etg_test {

using namespace std::chrono_literals;

inline bool wait_until(const std::function<bool()>& pred, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(5ms);
    }
    return pred();
}

// A collector serving on its own thread for the lifetime of the object.
class RunningCollector {
public:
    explicit RunningCollector(etg::Proto proto, std::uint16_t port = 0,
                              std::size_t max_ahead = etg::CollectorConfig{}.max_ahead,
                              etg::MqttBridge* bridge = nullptr)
        : RunningCollector(make_config(proto, port, max_ahead), bridge) {}

    explicit RunningCollector(etg::CollectorConfig cfg, etg::MqttBridge* bridge = nullptr)
        : collector_(std::move(cfg)) {
        std::string err;
        if (!collector_.open(&err)) throw std::runtime_error("collector open: " + err);
        collector_.set_mqtt_bridge(bridge);
        thread_ = std::thread([this] { collector_.run(stop_); });
    }
    ~RunningCollector() { shutdown(); }

    void shutdown() {
        stop_ = true;
        if (thread_.joinable()) thread_.join();
    }
    std::uint16_t port() const { return collector_.port(); }
    etg::CollectorStats stats() const { return collector_.stats(); }
    bool wait_records(std::uint64_t n, std::chrono::milliseconds timeout = 15000ms) const {
        return wait_until([&] { return stats().records >= n; }, timeout);
    }

    static etg::CollectorConfig make_config(etg::Proto proto, std::uint16_t port, std::size_t max_ahead) {
        etg::CollectorConfig c;
        c.proto = proto;
        c.bind = "127.0.0.1";
        c.port = port;
        c.max_ahead = max_ahead;
        // ETG_TEST_EVENT_LOOP=poll (or epoll, kqueue) runs every collector
        // test on that event loop instead of the default.
        if (const char* e = std::getenv("ETG_TEST_EVENT_LOOP")) {
            if (!etg::Poller::parse(e, &c.event_loop)) throw std::runtime_error(std::string("ETG_TEST_EVENT_LOOP: ") + e);
        }
        return c;
    }

    etg::Collector& collector() { return collector_; }

private:
    etg::Collector collector_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

inline constexpr std::uint64_t proto_max_records() { return etg::proto::kMaxRecords; }

inline etg::GatewayConfig base_config(etg::Proto proto, std::uint16_t port) {
    etg::GatewayConfig c;
    c.proto = proto;
    c.host = "127.0.0.1";
    c.port = port;
    c.device_id = 3;
    c.heartbeat_ms = 0;  // keep frame counts exact
    c.backoff_initial_ms = 20;
    c.backoff_max_ms = 200;
    return c;
}

inline std::uint16_t unused_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    socklen_t len = sizeof addr;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    ::close(fd);
    return ntohs(addr.sin_port);
}

inline void run_to_completion(etg::Gateway& gw) {
    gw.start();
    ASSERT_TRUE(wait_until([&] { return gw.finished(); }, 20000ms)) << "gateway did not finish";
    gw.stop();
}

// A chaos proxy relaying on its own thread for the lifetime of the object.
class RunningProxy {
public:
    explicit RunningProxy(etg::ChaosConfig cfg) : proxy_(std::move(cfg)) {
        std::string err;
        if (!proxy_.open(&err)) throw std::runtime_error("proxy open: " + err);
        thread_ = std::thread([this] { proxy_.run(stop_); });
    }
    ~RunningProxy() {
        stop_ = true;
        if (thread_.joinable()) thread_.join();
    }
    std::uint16_t port() const { return proxy_.port(); }
    etg::ChaosStats stats() const { return proxy_.stats(); }

private:
    etg::ChaosProxy proxy_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

}  // namespace etg_test
