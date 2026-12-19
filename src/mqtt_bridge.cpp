#include "etg/mqtt_bridge.hpp"

#include <chrono>
#include <cstdio>
#include <utility>

#include "etg/transport.hpp"

namespace etg {

namespace {

const char* kind_name(proto::SensorKind k) {
    switch (k) {
        case proto::SensorKind::Temperature: return "temperature";
        case proto::SensorKind::Humidity: return "humidity";
        case proto::SensorKind::Pressure: return "pressure";
        case proto::SensorKind::AccelX: return "accel_x";
        case proto::SensorKind::AccelY: return "accel_y";
        case proto::SensorKind::AccelZ: return "accel_z";
    }
    return "unknown";
}

}  // namespace

std::string MqttBridge::to_json(const proto::DecodedFrame& f) {
    std::string out;
    out.reserve(64 + f.header.record_count * 80);
    char buf[160];
    std::snprintf(buf, sizeof buf, "{\"device\":%u,\"session\":%u,\"seq\":%u,\"records\":[",
                  static_cast<unsigned>(f.header.device_id), static_cast<unsigned>(f.header.session_id),
                  static_cast<unsigned>(f.header.seq));
    out += buf;
    for (std::size_t i = 0; i < f.header.record_count; ++i) {
        const proto::Reading& r = f.records[i];
        std::snprintf(buf, sizeof buf, "%s{\"sensor\":%u,\"kind\":\"%s\",\"ts_us\":%llu,\"value\":%.7g}",
                      i == 0 ? "" : ",", static_cast<unsigned>(r.sensor_id), kind_name(r.kind),
                      static_cast<unsigned long long>(r.timestamp_us), static_cast<double>(r.value));
        out += buf;
    }
    out += "]}";
    return out;
}

MqttBridge::MqttBridge(MqttBridgeConfig cfg) : cfg_(std::move(cfg)) {
    if (cfg_.qos > 1) cfg_.qos = 1;
    if (cfg_.max_inflight == 0) cfg_.max_inflight = 1;
    if (cfg_.max_inflight > 65535) cfg_.max_inflight = 65535;
}

MqttBridge::~MqttBridge() { stop(0); }

void MqttBridge::start() {
    if (started_) return;
    started_ = true;
    thread_ = std::thread(&MqttBridge::run, this);
}

void MqttBridge::stop(std::uint32_t drain_ms) {
    if (!started_) return;
    draining_.store(true, std::memory_order_release);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(drain_ms);
    while (!done_.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    hard_stop_.store(true, std::memory_order_release);
    if (thread_.joinable()) thread_.join();
    started_ = false;
}

bool MqttBridge::offer(const proto::DecodedFrame& frame) {
    if (frame.header.type != proto::FrameType::Data) return false;
    Pending p;
    p.topic = cfg_.topic_prefix + "/" + std::to_string(frame.header.device_id) + "/telemetry";
    p.payload = to_json(frame);
    std::lock_guard<std::mutex> lock(mu_);
    ++stats_.offered;
    if (queue_.size() >= cfg_.queue_limit) {
        ++stats_.dropped_queue_full;
        return false;
    }
    queue_.push_back(std::move(p));
    return true;
}

MqttBridgeStats MqttBridge::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    MqttBridgeStats s = stats_;
    s.queued = queue_.size();
    s.inflight = inflight_size_;
    return s;
}

bool MqttBridge::sleep_unless_stopped(std::uint32_t ms) const {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (hard_stop_.load(std::memory_order_acquire)) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return !hard_stop_.load(std::memory_order_acquire);
}

void MqttBridge::run() {
    mqtt::Client client(cfg_.client);
    Backoff backoff(cfg_.backoff_initial_ms, cfg_.backoff_max_ms, 0xB0B);
    std::deque<Pending> inflight;  // QoS 1, oldest first
    std::uint16_t next_id = 1;
    bool ever_connected = false;
    const bool qos1 = cfg_.qos == 1;

    auto publish = [&](const Pending& p, bool dup) {
        return client.publish(p.topic, reinterpret_cast<const std::uint8_t*>(p.payload.data()), p.payload.size(),
                              cfg_.qos, p.id, dup);
    };
    auto set_inflight = [&] {
        std::lock_guard<std::mutex> lock(mu_);
        inflight_size_ = inflight.size();
    };

    while (!hard_stop_.load(std::memory_order_acquire)) {
        if (!client.connected()) {
            if (!client.connect()) {
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    ++stats_.connect_failures;
                }
                if (!sleep_unless_stopped(backoff.next_delay_ms())) break;
                continue;
            }
            backoff.reset();
            std::uint64_t resent = 0;
            // Everything the old connection never got a PUBACK for goes out
            // again, marked as a possible duplicate.
            for (const Pending& p : inflight) {
                if (!publish(p, true)) break;
                ++resent;
            }
            std::lock_guard<std::mutex> lock(mu_);
            ++stats_.connects;
            if (ever_connected) ++stats_.reconnects;
            ever_connected = true;
            stats_.resent += resent;
            if (!client.connected()) continue;
        }

        // Publish as much as the in-flight limit allows.
        std::uint64_t published = 0;
        while (!qos1 || inflight.size() < cfg_.max_inflight) {
            Pending p;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (queue_.empty()) break;
                p = std::move(queue_.front());
                queue_.pop_front();
            }
            if (qos1) {
                p.id = next_id;
                next_id = static_cast<std::uint16_t>(next_id == 65535 ? 1 : next_id + 1);
                inflight.push_back(p);
            }
            if (!publish(p, false)) {
                // QoS 1: it is in flight and goes out again after reconnect.
                // QoS 0: put it back so the reconnect sends it.
                if (!qos1) {
                    std::lock_guard<std::mutex> lock(mu_);
                    queue_.push_front(std::move(p));
                }
                break;
            }
            ++published;
        }
        if (published) {
            std::lock_guard<std::mutex> lock(mu_);
            stats_.published += published;
        }

        // Collect PUBACKs; wait briefly so an idle bridge doesn't spin.
        bool idle;
        {
            std::lock_guard<std::mutex> lock(mu_);
            idle = queue_.empty();
        }
        if (client.connected() && client.poll(idle || (qos1 && inflight.size() >= cfg_.max_inflight) ? 20 : 0)) {
            std::uint64_t acked = 0;
            for (std::uint16_t id : client.take_pubacks()) {
                for (auto it = inflight.begin(); it != inflight.end(); ++it) {
                    if (it->id == id) {
                        inflight.erase(it);
                        ++acked;
                        break;
                    }
                }
            }
            client.keepalive();
            if (acked) {
                std::lock_guard<std::mutex> lock(mu_);
                stats_.acked += acked;
            }
        }
        set_inflight();

        if (draining_.load(std::memory_order_acquire) && client.connected()) {
            std::lock_guard<std::mutex> lock(mu_);
            if (queue_.empty() && inflight.empty()) break;
        }
    }
    client.disconnect();
    done_.store(true, std::memory_order_release);
}

}  // namespace etg
