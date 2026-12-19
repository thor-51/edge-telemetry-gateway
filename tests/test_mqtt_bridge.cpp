// Collector -> MQTT bridge -> real Mosquitto broker.
#include <gtest/gtest.h>

#include <fcntl.h>

#include <memory>
#include <string>

#include "mqtt_helpers.hpp"

namespace {

using namespace std::chrono_literals;
using namespace etg_test;

std::size_t count_records(const std::string& json) {
    std::size_t n = 0;
    for (std::size_t pos = json.find("\"sensor\":"); pos != std::string::npos; pos = json.find("\"sensor\":", pos + 1)) ++n;
    return n;
}

etg::MqttBridgeConfig bridge_to(std::uint16_t port) {
    etg::MqttBridgeConfig c;
    c.client.port = port;
    c.client.client_id = "etg-collector-test";
    c.client.timeout_ms = 500;
    c.backoff_initial_ms = 50;
    c.backoff_max_ms = 200;
    return c;
}

bool wait_bridge(const etg::MqttBridge& b, const std::function<bool(const etg::MqttBridgeStats&)>& pred,
                 std::chrono::milliseconds timeout) {
    return wait_until([&] { return pred(b.stats()); }, timeout);
}

TEST(MqttBridge, JsonMatchesTheDocumentedFormat) {
    etg::proto::DecodedFrame f;
    f.header.type = etg::proto::FrameType::Data;
    f.header.device_id = 7;
    f.header.session_id = 4242;
    f.header.seq = 9;
    f.header.record_count = 2;
    f.records[0] = {1000001, 24.5f, 1, etg::proto::SensorKind::Temperature};
    f.records[1] = {1000002, -0.25f, 4, etg::proto::SensorKind::AccelX};
    EXPECT_EQ(etg::MqttBridge::to_json(f),
              "{\"device\":7,\"session\":4242,\"seq\":9,\"records\":["
              "{\"sensor\":1,\"kind\":\"temperature\",\"ts_us\":1000001,\"value\":24.5},"
              "{\"sensor\":4,\"kind\":\"accel_x\",\"ts_us\":1000002,\"value\":-0.25}]}");
}

TEST(MqttBridge, EveryRecordReachesAnMqttSubscriber) {
    Mosquitto broker;
    REQUIRE_MOSQUITTO(broker);
    etg::mqtt::Client sub(broker.config("dashboard"));
    ASSERT_TRUE(sub.connect());
    ASSERT_TRUE(sub.subscribe("etg/#", 1));

    etg::MqttBridge bridge(bridge_to(broker.port()));
    bridge.start();
    RunningCollector col(etg::Proto::Tcp, 0, etg::CollectorConfig{}.max_ahead, &bridge);
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.rate_hz = 0;
    cfg.max_readings = 20000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    ASSERT_TRUE(col.wait_records(20000));

    std::size_t records = 0, messages = 0;
    const auto deadline = std::chrono::steady_clock::now() + 15s;
    while (records < 20000 && std::chrono::steady_clock::now() < deadline) {
        ASSERT_TRUE(sub.poll(20));
        for (const auto& m : sub.take_messages()) {
            EXPECT_EQ(m.topic, "etg/3/telemetry");
            records += count_records(std::string(m.payload.begin(), m.payload.end()));
            ++messages;
        }
    }
    EXPECT_EQ(records, 20000u);
    EXPECT_EQ(messages, col.stats().frames_ok);
    ASSERT_TRUE(wait_bridge(bridge, [](const auto& s) { return s.acked == s.offered; }, 5000ms));
    const auto s = bridge.stats();
    EXPECT_EQ(s.offered, col.stats().frames_ok);
    EXPECT_EQ(s.published, s.offered);
    EXPECT_EQ(s.dropped_queue_full, 0u);
}

TEST(MqttBridge, DeadBrokerNeverStallsTheCollector) {
    auto bc = bridge_to(unused_port());  // nothing listening
    bc.queue_limit = 50;
    etg::MqttBridge bridge(bc);
    bridge.start();
    RunningCollector col(etg::Proto::Tcp, 0, etg::CollectorConfig{}.max_ahead, &bridge);
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.rate_hz = 0;
    cfg.max_readings = 20000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);

    // The collector takes everything at full speed; the bridge keeps what
    // fits in its queue and counts the rest as dropped.
    ASSERT_TRUE(col.wait_records(20000));
    const auto s = bridge.stats();
    EXPECT_EQ(s.offered, col.stats().frames_ok);
    EXPECT_EQ(s.queued, 50u);
    EXPECT_EQ(s.dropped_queue_full, s.offered - 50);
    EXPECT_EQ(s.published, 0u);
    EXPECT_GT(s.connect_failures, 0u);
    bridge.stop(0);
}

TEST(MqttBridge, MessagesQueuedWhileTheBrokerIsDownAreDeliveredWhenItStarts) {
    const std::uint16_t port = unused_port();
    etg::MqttBridge bridge(bridge_to(port));
    bridge.start();
    RunningCollector col(etg::Proto::Tcp, 0, etg::CollectorConfig{}.max_ahead, &bridge);
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.rate_hz = 0;
    cfg.max_readings = 5000;
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    run_to_completion(*gw);
    ASSERT_TRUE(col.wait_records(5000));
    ASSERT_GT(bridge.stats().queued, 0u);
    ASSERT_EQ(bridge.stats().published, 0u);

    Mosquitto broker(port);  // the broker comes up late
    REQUIRE_MOSQUITTO(broker);
    ASSERT_TRUE(wait_bridge(bridge, [](const auto& s) { return s.offered > 0 && s.acked == s.offered; }, 10000ms));
    const auto s = bridge.stats();
    EXPECT_EQ(s.connects, 1u);
    EXPECT_GT(s.connect_failures, 0u);
    EXPECT_EQ(s.dropped_queue_full, 0u);
}

TEST(MqttBridge, EveryMessageIsAcknowledgedDespiteABrokerRestart) {
    // QoS 1: messages in flight when the broker dies are resent (DUP) to the
    // restarted broker, so every message ends up PUBACKed by one of them.
    const std::uint16_t port = unused_port();
    auto first = std::make_unique<Mosquitto>(port);
    REQUIRE_MOSQUITTO(*first);
    etg::MqttBridge bridge(bridge_to(port));
    bridge.start();
    RunningCollector col(etg::Proto::Tcp, 0, etg::CollectorConfig{}.max_ahead, &bridge);
    auto cfg = base_config(etg::Proto::Tcp, col.port());
    cfg.rate_hz = 20000;
    cfg.max_readings = 40000;  // ~2 s
    cfg.overflow = etg::OverflowPolicy::Block;
    auto gw = std::make_unique<etg::Gateway>(cfg);
    gw->start();

    ASSERT_TRUE(wait_bridge(bridge, [](const auto& s) { return s.acked > 50; }, 5000ms));
    first->stop();  // broker goes away mid-stream
    std::this_thread::sleep_for(300ms);
    Mosquitto second(port);
    ASSERT_TRUE(second.available());

    ASSERT_TRUE(wait_until([&] { return gw->finished(); }, 20000ms));
    gw->stop();
    ASSERT_TRUE(col.wait_records(40000));
    ASSERT_TRUE(wait_bridge(bridge, [](const auto& s) { return s.acked == s.offered; }, 10000ms))
        << "acked " << bridge.stats().acked << " of " << bridge.stats().offered;
    const auto s = bridge.stats();
    EXPECT_GE(s.reconnects, 1u);
    EXPECT_GT(s.resent, 0u) << "the restart should catch messages in flight";
    EXPECT_EQ(s.dropped_queue_full, 0u);
    RecordProperty("resent_after_restart", std::to_string(s.resent));
}

}  // namespace
