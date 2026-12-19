// The MQTT client against a real Mosquitto broker.
#include <gtest/gtest.h>

#include <fcntl.h>

#include <string>
#include <vector>

#include "mqtt_helpers.hpp"

namespace {

using namespace std::chrono_literals;
using namespace etg_test;
using etg::mqtt::Client;

std::vector<std::uint8_t> bytes(const std::string& s) { return {s.begin(), s.end()}; }

TEST(MqttClient, PublishesQos0InOrderToASubscriber) {
    Mosquitto broker;
    REQUIRE_MOSQUITTO(broker);
    Client sub(broker.config("sub")), pub(broker.config("pub"));
    std::string err;
    ASSERT_TRUE(sub.connect(&err)) << err;
    ASSERT_TRUE(sub.subscribe("etg/#", 0));
    ASSERT_TRUE(pub.connect(&err)) << err;

    for (int i = 0; i < 200; ++i) {
        const auto b = bytes("msg-" + std::to_string(i));
        ASSERT_TRUE(pub.publish("etg/7/telemetry", b.data(), b.size(), 0));
    }
    const auto got = collect(sub, 200, 5000ms);
    ASSERT_EQ(got.size(), 200u);
    for (int i = 0; i < 200; ++i) {
        EXPECT_EQ(got[i].topic, "etg/7/telemetry");
        EXPECT_EQ(std::string(got[i].payload.begin(), got[i].payload.end()), "msg-" + std::to_string(i));
    }
}

TEST(MqttClient, Qos1PublishesAreAcknowledgedByTheBroker) {
    Mosquitto broker;
    REQUIRE_MOSQUITTO(broker);
    Client sub(broker.config("sub")), pub(broker.config("pub"));
    ASSERT_TRUE(sub.connect());
    ASSERT_TRUE(sub.subscribe("etg/#", 1));
    ASSERT_TRUE(pub.connect());

    std::vector<std::uint16_t> acked;
    for (std::uint16_t id = 1; id <= 50; ++id) {
        const auto b = bytes("q1-" + std::to_string(id));
        ASSERT_TRUE(pub.publish("etg/1/telemetry", b.data(), b.size(), 1, id));
    }
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (acked.size() < 50 && std::chrono::steady_clock::now() < deadline) {
        ASSERT_TRUE(pub.poll(20));
        for (auto id : pub.take_pubacks()) acked.push_back(id);
    }
    ASSERT_EQ(acked.size(), 50u);
    for (std::uint16_t i = 0; i < 50; ++i) EXPECT_EQ(acked[i], i + 1);

    const auto got = collect(sub, 50, 5000ms);
    ASSERT_EQ(got.size(), 50u);
    EXPECT_EQ(got[0].qos, 1);  // delivered at QoS 1 (and PUBACKed by our subscriber)
}

TEST(MqttClient, ConnectFailsFastWithNoBroker) {
    etg::mqtt::ClientConfig c;
    c.port = unused_port();
    c.timeout_ms = 500;
    Client cl(c);
    std::string err;
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_FALSE(cl.connect(&err));
    EXPECT_LT(std::chrono::steady_clock::now() - t0, 2s);
    EXPECT_FALSE(err.empty());
    EXPECT_FALSE(cl.connected());
}

TEST(MqttClient, KeepalivePingsHoldAnIdleConnectionOpen) {
    // Two idle clients with a 1 s keepalive; only one sends PINGREQs. The
    // broker must drop the silent one and keep the pinging one. (Mosquitto
    // enforces a 1 s keepalive after ~5 s, so the window is 8 s: a shorter
    // one would pass even if pings were never sent.)
    Mosquitto broker;
    REQUIRE_MOSQUITTO(broker);
    auto ping_cfg = broker.config("pinger");
    ping_cfg.keepalive_s = 1;
    auto silent_cfg = broker.config("silent");
    silent_cfg.keepalive_s = 1;
    Client pinger(ping_cfg), silent(silent_cfg), sub(broker.config("sub"));
    ASSERT_TRUE(sub.connect());
    ASSERT_TRUE(sub.subscribe("etg/#", 0));
    ASSERT_TRUE(pinger.connect());
    ASSERT_TRUE(silent.connect());

    bool silent_dropped = false;
    const auto end = std::chrono::steady_clock::now() + 8s;
    while (std::chrono::steady_clock::now() < end) {
        ASSERT_TRUE(pinger.keepalive());
        ASSERT_TRUE(pinger.poll(50)) << "broker dropped the pinging connection";
        if (!silent_dropped && !silent.poll(0)) silent_dropped = true;
        sub.keepalive();
        sub.poll(0);
    }
    EXPECT_TRUE(silent_dropped) << "broker never enforced the keepalive, so this test proves nothing";
    const auto b = bytes("still here");
    ASSERT_TRUE(pinger.publish("etg/9/telemetry", b.data(), b.size(), 0));
    EXPECT_EQ(collect(sub, 1, 2000ms).size(), 1u);
}

}  // namespace
