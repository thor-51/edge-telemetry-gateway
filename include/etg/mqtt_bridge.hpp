// Forwards every data frame the collector accepts to an MQTT broker, as JSON
// on topic <prefix>/<device_id>/telemetry, for dashboards and IoT tooling.
//
//   collector --offer()--> [bounded queue] --> publisher thread --> broker
//
// offer() never blocks: if the broker is slow or down and the queue is full,
// the message is dropped and counted, so MQTT can never stall the collector's
// receive loop (and through it the gateways' ACKs).
//
// QoS 1: each message stays "in flight" until the broker PUBACKs it, and
// in-flight messages are resent with the DUP flag after a reconnect - the
// same idea as the gateway's retransmit window, one hop further.
#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "etg/mqtt.hpp"
#include "etg/protocol.hpp"

namespace etg {

struct MqttBridgeConfig {
    mqtt::ClientConfig client;
    std::string topic_prefix = "etg";
    std::uint8_t qos = 1;               // 0 or 1
    std::size_t queue_limit = 10000;    // messages waiting to be published
    std::size_t max_inflight = 64;      // QoS 1 messages awaiting PUBACK
    std::uint32_t backoff_initial_ms = 100;
    std::uint32_t backoff_max_ms = 5000;
};

struct MqttBridgeStats {
    std::uint64_t offered = 0;            // frames handed to the bridge
    std::uint64_t published = 0;          // first transmissions
    std::uint64_t acked = 0;              // QoS 1 PUBACKs received
    std::uint64_t resent = 0;             // QoS 1 resends (DUP) after reconnect
    std::uint64_t dropped_queue_full = 0;
    std::uint64_t connects = 0;
    std::uint64_t reconnects = 0;
    std::uint64_t connect_failures = 0;
    std::size_t queued = 0;
    std::size_t inflight = 0;
};

class MqttBridge {
public:
    explicit MqttBridge(MqttBridgeConfig cfg);
    ~MqttBridge();
    MqttBridge(const MqttBridge&) = delete;
    MqttBridge& operator=(const MqttBridge&) = delete;

    void start();
    // Stops taking new work, gives the publisher up to drain_ms to flush the
    // queue (and, for QoS 1, collect PUBACKs), then disconnects.
    void stop(std::uint32_t drain_ms = 1000);

    // Thread-safe and non-blocking. Returns false if the message was dropped.
    bool offer(const proto::DecodedFrame& frame);

    MqttBridgeStats stats() const;
    const MqttBridgeConfig& config() const noexcept { return cfg_; }

    // {"device":1,"session":7,"seq":42,"records":[{"sensor":1,"kind":
    //  "temperature","ts_us":123,"value":24.5}, ...]}
    static std::string to_json(const proto::DecodedFrame& frame);

private:
    struct Pending {
        std::string topic;
        std::string payload;
        std::uint16_t id = 0;
    };

    void run();
    bool sleep_unless_stopped(std::uint32_t ms) const;

    MqttBridgeConfig cfg_;
    mutable std::mutex mu_;
    std::deque<Pending> queue_;
    MqttBridgeStats stats_;
    std::size_t inflight_size_ = 0;  // mirror of the publisher's in-flight count, for stats()

    std::atomic<bool> draining_{false};
    std::atomic<bool> hard_stop_{false};
    std::atomic<bool> done_{false};
    bool started_ = false;
    std::thread thread_;
};

}  // namespace etg
