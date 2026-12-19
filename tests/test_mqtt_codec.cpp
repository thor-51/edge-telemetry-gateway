#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

#include "etg/mqtt.hpp"

namespace {

using namespace etg::mqtt;
using Bytes = std::vector<std::uint8_t>;

Bytes rl(std::size_t n) {
    Bytes out;
    EXPECT_TRUE(encode_remaining_length(n, out));
    return out;
}

TEST(MqttCodec, RemainingLengthBoundaries) {
    // The boundary values from the spec's table (MQTT 3.1.1, 2.2.3).
    EXPECT_EQ(rl(0), (Bytes{0x00}));
    EXPECT_EQ(rl(127), (Bytes{0x7F}));
    EXPECT_EQ(rl(128), (Bytes{0x80, 0x01}));
    EXPECT_EQ(rl(16383), (Bytes{0xFF, 0x7F}));
    EXPECT_EQ(rl(16384), (Bytes{0x80, 0x80, 0x01}));
    EXPECT_EQ(rl(2097151), (Bytes{0xFF, 0xFF, 0x7F}));
    EXPECT_EQ(rl(2097152), (Bytes{0x80, 0x80, 0x80, 0x01}));
    EXPECT_EQ(rl(kMaxRemainingLength), (Bytes{0xFF, 0xFF, 0xFF, 0x7F}));
    Bytes out;
    EXPECT_FALSE(encode_remaining_length(kMaxRemainingLength + 1, out));
}

TEST(MqttCodec, ConnectBytes) {
    Bytes out;
    encode_connect("etg", 30, true, out);
    const Bytes want = {0x10, 0x0F,                          // CONNECT, remaining length 15
                        0x00, 0x04, 'M', 'Q', 'T', 'T',      // protocol name
                        0x04,                                // level 4 = 3.1.1
                        0x02,                                // clean session
                        0x00, 0x1E,                          // keepalive 30 s
                        0x00, 0x03, 'e', 't', 'g'};          // client id
    EXPECT_EQ(out, want);
}

TEST(MqttCodec, PublishBytes) {
    const std::uint8_t hi[] = {'h', 'i'};
    Bytes q0;
    encode_publish("a/b", hi, 2, 0, false, false, 0, q0);
    EXPECT_EQ(q0, (Bytes{0x30, 0x07, 0x00, 0x03, 'a', '/', 'b', 'h', 'i'}));

    Bytes q1;
    encode_publish("a/b", hi, 2, 1, false, true, 10, q1);  // QoS 1, DUP, packet id 10
    EXPECT_EQ(q1, (Bytes{0x3A, 0x09, 0x00, 0x03, 'a', '/', 'b', 0x00, 0x0A, 'h', 'i'}));
}

TEST(MqttCodec, SubscribePubackPingDisconnectBytes) {
    Bytes sub, ack, ping, disc;
    encode_subscribe(1, "etg/#", 1, sub);
    EXPECT_EQ(sub, (Bytes{0x82, 0x0A, 0x00, 0x01, 0x00, 0x05, 'e', 't', 'g', '/', '#', 0x01}));
    encode_puback(10, ack);
    EXPECT_EQ(ack, (Bytes{0x40, 0x02, 0x00, 0x0A}));
    encode_pingreq(ping);
    EXPECT_EQ(ping, (Bytes{0xC0, 0x00}));
    encode_disconnect(disc);
    EXPECT_EQ(disc, (Bytes{0xE0, 0x00}));
}

TEST(MqttCodec, ReaderReassemblesSplitAndBatchedPackets) {
    // A large PUBLISH (multi-byte remaining length) followed by a PUBACK,
    // fed one byte at a time, then all at once.
    const std::string payload(300, 'x');
    Bytes stream;
    encode_publish("etg/1/telemetry", reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size(), 1,
                   false, false, 7, stream);
    encode_puback(7, stream);

    for (std::size_t chunk : {1u, 3u, 1000u}) {
        PacketReader r;
        std::vector<Packet> got;
        for (std::size_t off = 0; off < stream.size(); off += chunk) {
            r.feed(stream.data() + off, std::min(chunk, stream.size() - off));
            Packet p;
            while (r.next(p) == PacketReader::Status::Ok) got.push_back(p);
        }
        ASSERT_EQ(got.size(), 2u) << "chunk " << chunk;
        Message m;
        ASSERT_TRUE(parse_publish(got[0], m));
        EXPECT_EQ(m.topic, "etg/1/telemetry");
        EXPECT_EQ(m.qos, 1);
        EXPECT_EQ(m.packet_id, 7);
        EXPECT_EQ(std::string(m.payload.begin(), m.payload.end()), payload);
        std::uint16_t id = 0;
        ASSERT_TRUE(parse_puback(got[1], id));
        EXPECT_EQ(id, 7);
        EXPECT_EQ(r.buffered(), 0u);
    }
}

TEST(MqttCodec, ReaderRejectsFiveByteRemainingLength) {
    const Bytes bad = {0x30, 0x80, 0x80, 0x80, 0x80, 0x01};
    PacketReader r;
    r.feed(bad.data(), bad.size());
    Packet p;
    EXPECT_EQ(r.next(p), PacketReader::Status::Malformed);
}

TEST(MqttCodec, ReaderEnforcesFixedHeaderRules) {
    // Found by fuzzing: the reader used to accept packets MQTT 3.1.1 forbids.
    auto status = [](Bytes b) {
        PacketReader r;
        r.feed(b.data(), b.size());
        Packet p;
        return r.next(p);
    };
    using S = PacketReader::Status;
    EXPECT_EQ(status({0x00, 0x00}), S::Malformed);              // type 0 is reserved
    EXPECT_EQ(status({0xF0, 0x00}), S::Malformed);              // type 15 is reserved
    EXPECT_EQ(status({0x6F, 0x00}), S::Malformed);              // PUBREL needs flags 0b0010
    EXPECT_EQ(status({0x62, 0x02, 0x00, 0x01}), S::Ok);         // ...like this
    EXPECT_EQ(status({0x41, 0x02, 0x00, 0x01}), S::Malformed);  // PUBACK needs flags 0
    EXPECT_EQ(status({0xD1, 0x00}), S::Malformed);              // PINGRESP needs flags 0
    EXPECT_EQ(status({0x36, 0x05, 0x00, 0x01, 't', 0x00, 0x01}), S::Malformed);  // PUBLISH QoS 3
    EXPECT_EQ(status({0x3B, 0x05, 0x00, 0x01, 't', 0x00, 0x01}), S::Ok);  // PUBLISH any valid flags
}

TEST(MqttCodec, ParsesConnackAndSuback) {
    Packet p;
    p.type = PacketType::Connack;
    p.body = {0x00, 0x00};
    bool present = true;
    std::uint8_t rc = 99;
    ASSERT_TRUE(parse_connack(p, present, rc));
    EXPECT_FALSE(present);
    EXPECT_EQ(rc, 0);

    p.type = PacketType::Suback;
    p.body = {0x00, 0x01, 0x01};
    std::uint16_t id = 0;
    std::uint8_t qos = 0;
    ASSERT_TRUE(parse_suback(p, id, qos));
    EXPECT_EQ(id, 1);
    EXPECT_EQ(qos, 1);
    p.body = {0x00, 0x01, 0x80};  // refused
    EXPECT_FALSE(parse_suback(p, id, qos));
}

}  // namespace
