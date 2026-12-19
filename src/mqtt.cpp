#include "etg/mqtt.hpp"

namespace etg::mqtt {

namespace {

void put_u16(std::uint16_t v, std::vector<std::uint8_t>& out) {
    out.push_back(static_cast<std::uint8_t>(v >> 8));  // MQTT is big-endian
    out.push_back(static_cast<std::uint8_t>(v));
}

void put_string(const std::string& s, std::vector<std::uint8_t>& out) {
    put_u16(static_cast<std::uint16_t>(s.size()), out);
    out.insert(out.end(), s.begin(), s.end());
}

std::uint16_t get_u16(const std::uint8_t* p) { return static_cast<std::uint16_t>((p[0] << 8) | p[1]); }

// Fixed header + body.
void finish(PacketType type, std::uint8_t flags, const std::vector<std::uint8_t>& body,
            std::vector<std::uint8_t>& out) {
    out.push_back(static_cast<std::uint8_t>((static_cast<std::uint8_t>(type) << 4) | (flags & 0x0F)));
    encode_remaining_length(body.size(), out);
    out.insert(out.end(), body.begin(), body.end());
}

}  // namespace

bool encode_remaining_length(std::size_t len, std::vector<std::uint8_t>& out) {
    if (len > kMaxRemainingLength) return false;
    do {
        auto byte = static_cast<std::uint8_t>(len % 128);
        len /= 128;
        if (len > 0) byte |= 0x80;  // continuation bit
        out.push_back(byte);
    } while (len > 0);
    return true;
}

void encode_connect(const std::string& client_id, std::uint16_t keepalive_s, bool clean_session,
                    std::vector<std::uint8_t>& out) {
    std::vector<std::uint8_t> body;
    put_string("MQTT", body);  // protocol name
    body.push_back(4);         // protocol level 4 = 3.1.1
    body.push_back(clean_session ? 0x02 : 0x00);
    put_u16(keepalive_s, body);
    put_string(client_id, body);
    finish(PacketType::Connect, 0, body, out);
}

void encode_publish(const std::string& topic, const std::uint8_t* payload, std::size_t len, std::uint8_t qos,
                    bool retain, bool dup, std::uint16_t packet_id, std::vector<std::uint8_t>& out) {
    std::vector<std::uint8_t> body;
    body.reserve(2 + topic.size() + 2 + len);
    put_string(topic, body);
    if (qos > 0) put_u16(packet_id, body);
    body.insert(body.end(), payload, payload + len);
    const std::uint8_t flags =
        static_cast<std::uint8_t>((dup ? 0x08 : 0) | ((qos & 0x03) << 1) | (retain ? 0x01 : 0));
    finish(PacketType::Publish, flags, body, out);
}

void encode_puback(std::uint16_t packet_id, std::vector<std::uint8_t>& out) {
    std::vector<std::uint8_t> body;
    put_u16(packet_id, body);
    finish(PacketType::Puback, 0, body, out);
}

void encode_subscribe(std::uint16_t packet_id, const std::string& topic_filter, std::uint8_t qos,
                      std::vector<std::uint8_t>& out) {
    std::vector<std::uint8_t> body;
    put_u16(packet_id, body);
    put_string(topic_filter, body);
    body.push_back(qos & 0x03);
    finish(PacketType::Subscribe, 0x02, body, out);  // flags fixed to 0b0010 by the spec
}

void encode_pingreq(std::vector<std::uint8_t>& out) {
    out.push_back(static_cast<std::uint8_t>(PacketType::Pingreq) << 4);
    out.push_back(0);
}

void encode_disconnect(std::vector<std::uint8_t>& out) {
    out.push_back(static_cast<std::uint8_t>(PacketType::Disconnect) << 4);
    out.push_back(0);
}

void PacketReader::feed(const std::uint8_t* data, std::size_t len) {
    if (pos_ > 0 && pos_ == buf_.size()) {
        buf_.clear();
        pos_ = 0;
    } else if (pos_ > 64 * 1024) {
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(pos_));
        pos_ = 0;
    }
    buf_.insert(buf_.end(), data, data + len);
}

PacketReader::Status PacketReader::next(Packet& out) {
    const std::size_t avail = buf_.size() - pos_;
    if (avail < 2) return Status::NeedMore;
    const std::uint8_t* p = buf_.data() + pos_;

    std::size_t len = 0;
    std::size_t multiplier = 1;
    std::size_t i = 1;
    for (;; ++i) {
        if (i > 4) return Status::Malformed;  // more than 4 length bytes
        if (i >= avail) return Status::NeedMore;
        len += (p[i] & 0x7F) * multiplier;
        multiplier *= 128;
        if ((p[i] & 0x80) == 0) break;
    }
    const std::size_t header = i + 1;
    if (avail < header + len) return Status::NeedMore;

    out.type = static_cast<PacketType>(p[0] >> 4);
    out.flags = p[0] & 0x0F;
    out.body.assign(p + header, p + header + len);
    pos_ += header + len;
    return Status::Ok;
}

bool parse_connack(const Packet& p, bool& session_present, std::uint8_t& return_code) {
    if (p.type != PacketType::Connack || p.body.size() != 2) return false;
    session_present = (p.body[0] & 0x01) != 0;
    return_code = p.body[1];
    return true;
}

bool parse_puback(const Packet& p, std::uint16_t& packet_id) {
    if (p.type != PacketType::Puback || p.body.size() != 2) return false;
    packet_id = get_u16(p.body.data());
    return true;
}

bool parse_suback(const Packet& p, std::uint16_t& packet_id, std::uint8_t& granted_qos) {
    if (p.type != PacketType::Suback || p.body.size() != 3) return false;
    packet_id = get_u16(p.body.data());
    granted_qos = p.body[2];
    return granted_qos != 0x80;  // 0x80 = subscription refused
}

bool parse_publish(const Packet& p, Message& out) {
    if (p.type != PacketType::Publish || p.body.size() < 2) return false;
    out.qos = (p.flags >> 1) & 0x03;
    out.retain = (p.flags & 0x01) != 0;
    out.dup = (p.flags & 0x08) != 0;
    if (out.qos > 2) return false;
    const std::size_t topic_len = get_u16(p.body.data());
    std::size_t off = 2 + topic_len;
    if (off > p.body.size()) return false;
    out.topic.assign(reinterpret_cast<const char*>(p.body.data() + 2), topic_len);
    out.packet_id = 0;
    if (out.qos > 0) {
        if (off + 2 > p.body.size()) return false;
        out.packet_id = get_u16(p.body.data() + off);
        off += 2;
    }
    out.payload.assign(p.body.begin() + static_cast<std::ptrdiff_t>(off), p.body.end());
    return true;
}

}  // namespace etg::mqtt
