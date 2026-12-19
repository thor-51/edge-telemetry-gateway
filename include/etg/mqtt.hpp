// Minimal MQTT 3.1.1 (OASIS standard) packet codec: what a telemetry
// publisher needs, plus SUBSCRIBE so tests can listen.
//
//   CONNECT / CONNACK, PUBLISH (QoS 0 and 1) / PUBACK, SUBSCRIBE / SUBACK,
//   PINGREQ / PINGRESP, DISCONNECT
//
// Every packet is a fixed header (type << 4 | flags, then the "remaining
// length" as a 1-4 byte varint) followed by a variable header and payload.
// This runs on the collector (cloud) side, so it uses std::vector freely.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace etg::mqtt {

enum class PacketType : std::uint8_t {
    Connect = 1,
    Connack = 2,
    Publish = 3,
    Puback = 4,
    Subscribe = 8,
    Suback = 9,
    Pingreq = 12,
    Pingresp = 13,
    Disconnect = 14,
};

// Largest value the 4-byte remaining-length varint can carry (spec 2.2.3).
inline constexpr std::size_t kMaxRemainingLength = 268'435'455;

// Appends the remaining-length varint. Returns false if len is too large.
bool encode_remaining_length(std::size_t len, std::vector<std::uint8_t>& out);

// Each encoder appends one complete packet to `out`.
void encode_connect(const std::string& client_id, std::uint16_t keepalive_s, bool clean_session,
                    std::vector<std::uint8_t>& out);
void encode_publish(const std::string& topic, const std::uint8_t* payload, std::size_t len, std::uint8_t qos,
                    bool retain, bool dup, std::uint16_t packet_id, std::vector<std::uint8_t>& out);
void encode_puback(std::uint16_t packet_id, std::vector<std::uint8_t>& out);
void encode_subscribe(std::uint16_t packet_id, const std::string& topic_filter, std::uint8_t qos,
                      std::vector<std::uint8_t>& out);
void encode_pingreq(std::vector<std::uint8_t>& out);
void encode_disconnect(std::vector<std::uint8_t>& out);

struct Packet {
    PacketType type = PacketType::Connect;
    std::uint8_t flags = 0;  // low nibble of the first byte
    std::vector<std::uint8_t> body;
};

// Reassembles packets from a TCP byte stream.
class PacketReader {
public:
    enum class Status { Ok, NeedMore, Malformed };
    void feed(const std::uint8_t* data, std::size_t len);
    Status next(Packet& out);
    std::size_t buffered() const noexcept { return buf_.size() - pos_; }

private:
    std::vector<std::uint8_t> buf_;
    std::size_t pos_ = 0;
};

// CONNACK return codes (spec 3.2.2.3); 0 = accepted.
bool parse_connack(const Packet& p, bool& session_present, std::uint8_t& return_code);
bool parse_puback(const Packet& p, std::uint16_t& packet_id);
bool parse_suback(const Packet& p, std::uint16_t& packet_id, std::uint8_t& granted_qos);

struct Message {
    std::string topic;
    std::vector<std::uint8_t> payload;
    std::uint8_t qos = 0;
    bool retain = false;
    bool dup = false;
    std::uint16_t packet_id = 0;  // QoS 1 only
};
bool parse_publish(const Packet& p, Message& out);

}  // namespace etg::mqtt
