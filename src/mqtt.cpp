#include "etg/mqtt.hpp"

#include <utility>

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

    // Fixed-header rules a receiver must enforce (MQTT 3.1.1, 2.2.1-2.2.2,
    // 3.3.1): types 0 and 15 are reserved; PUBREL, SUBSCRIBE and UNSUBSCRIBE
    // must carry flags 0b0010 and every other non-PUBLISH type 0b0000; a
    // PUBLISH must not have both QoS bits set. Found by fuzzing.
    const std::uint8_t type = p[0] >> 4;
    const std::uint8_t flags = p[0] & 0x0F;
    if (type == 0 || type == 15) return Status::Malformed;
    if (type == 3) {
        if ((flags & 0x06) == 0x06) return Status::Malformed;
    } else {
        const std::uint8_t required = (type == 6 || type == 8 || type == 10) ? 0x02 : 0x00;
        if (flags != required) return Status::Malformed;
    }

    out.type = static_cast<PacketType>(type);
    out.flags = flags;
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

// ---- client ----------------------------------------------------------------

#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>

namespace etg::mqtt {

namespace {
#if defined(MSG_NOSIGNAL)
constexpr int kNoSignal = MSG_NOSIGNAL;
#else
constexpr int kNoSignal = 0;
#endif
}  // namespace

Client::Client(ClientConfig cfg) : cfg_(std::move(cfg)) {}

Client::~Client() { drop(); }

bool Client::connect(std::string* err) {
    auto fail = [&](const std::string& why) {
        if (err) *err = why;
        sock_.reset();
        return false;
    };
    drop();
    reader_ = PacketReader{};

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    char port[8];
    std::snprintf(port, sizeof port, "%u", static_cast<unsigned>(cfg_.port));
    if (::getaddrinfo(cfg_.host.c_str(), port, &hints, &res) != 0 || res == nullptr) {
        return fail("cannot resolve " + cfg_.host);
    }
    for (addrinfo* ai = res; ai != nullptr && !sock_.valid(); ai = ai->ai_next) {
        Socket s(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
        if (!s.valid()) continue;
        const int flags = ::fcntl(s.get(), F_GETFL, 0);
        ::fcntl(s.get(), F_SETFL, flags | O_NONBLOCK);
        int rc = ::connect(s.get(), ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            pollfd pfd{s.get(), POLLOUT, 0};
            rc = ::poll(&pfd, 1, cfg_.timeout_ms) == 1 ? 0 : -1;
            int soerr = 0;
            socklen_t len = sizeof soerr;
            if (rc == 0 && (::getsockopt(s.get(), SOL_SOCKET, SO_ERROR, &soerr, &len) != 0 || soerr != 0)) rc = -1;
        }
        if (rc != 0) continue;
        ::fcntl(s.get(), F_SETFL, flags & ~O_NONBLOCK);
        int one = 1;
        ::setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#if defined(SO_NOSIGPIPE)
        ::setsockopt(s.get(), SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
        timeval tv{};
        tv.tv_sec = cfg_.timeout_ms / 1000;
        tv.tv_usec = (cfg_.timeout_ms % 1000) * 1000;
        ::setsockopt(s.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        sock_ = std::move(s);
    }
    ::freeaddrinfo(res);
    if (!sock_.valid()) return fail("cannot connect to " + cfg_.host + ":" + port);

    std::vector<std::uint8_t> pkt;
    encode_connect(cfg_.client_id, cfg_.keepalive_s, cfg_.clean_session, pkt);
    if (!send_bytes(pkt)) return fail("CONNECT send failed");
    Packet ack;
    if (!wait_for(PacketType::Connack, ack, cfg_.timeout_ms)) return fail("no CONNACK");
    bool present = false;
    std::uint8_t rc = 0;
    if (!parse_connack(ack, present, rc)) return fail("malformed CONNACK");
    if (rc != 0) return fail("broker refused connection, code " + std::to_string(rc));
    return true;
}

void Client::disconnect() {
    if (!sock_.valid()) return;
    std::vector<std::uint8_t> pkt;
    encode_disconnect(pkt);
    send_bytes(pkt);
    drop();
}

void Client::drop() { sock_.reset(); }

bool Client::send_bytes(const std::vector<std::uint8_t>& bytes) {
    std::size_t off = 0;
    while (off < bytes.size()) {
        if (!sock_.valid()) return false;
        const ssize_t n = ::send(sock_.get(), bytes.data() + off, bytes.size() - off, kNoSignal);
        if (n > 0) {
            off += static_cast<std::size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            drop();
            return false;
        }
    }
    last_send_ = std::chrono::steady_clock::now();
    return true;
}

bool Client::publish(const std::string& topic, const std::uint8_t* payload, std::size_t len, std::uint8_t qos,
                     std::uint16_t packet_id, bool dup) {
    std::vector<std::uint8_t> pkt;
    encode_publish(topic, payload, len, qos, false, dup, packet_id, pkt);
    return send_bytes(pkt);
}

bool Client::subscribe(const std::string& filter, std::uint8_t qos) {
    std::vector<std::uint8_t> pkt;
    encode_subscribe(1, filter, qos, pkt);
    if (!send_bytes(pkt)) return false;
    Packet ack;
    std::uint16_t id = 0;
    std::uint8_t granted = 0;
    return wait_for(PacketType::Suback, ack, cfg_.timeout_ms) && parse_suback(ack, id, granted);
}

bool Client::read_some(int timeout_ms) {
    if (!sock_.valid()) return false;
    pollfd pfd{sock_.get(), POLLIN, 0};
    const int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc < 0) return errno == EINTR;
    if (rc == 0) return true;
    std::uint8_t buf[16 * 1024];
    for (;;) {
        const ssize_t n = ::recv(sock_.get(), buf, sizeof buf, MSG_DONTWAIT);
        if (n > 0) {
            reader_.feed(buf, static_cast<std::size_t>(n));
            if (static_cast<std::size_t>(n) < sizeof buf) return true;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return true;
        drop();  // EOF or error
        return false;
    }
}

bool Client::handle(const Packet& p) {
    switch (p.type) {
        case PacketType::Puback: {
            std::uint16_t id = 0;
            if (parse_puback(p, id)) pubacks_.push_back(id);
            return true;
        }
        case PacketType::Publish: {
            Message m;
            if (!parse_publish(p, m)) return true;
            if (m.qos == 1) {
                std::vector<std::uint8_t> ack;
                encode_puback(m.packet_id, ack);
                if (!send_bytes(ack)) return false;
            }
            messages_.push_back(std::move(m));
            return true;
        }
        default:
            return true;  // PINGRESP and anything else needs no action
    }
}

bool Client::poll(int timeout_ms) {
    if (!read_some(timeout_ms)) return false;
    Packet p;
    for (;;) {
        const auto st = reader_.next(p);
        if (st == PacketReader::Status::NeedMore) return true;
        if (st == PacketReader::Status::Malformed) {
            drop();
            return false;
        }
        if (!handle(p)) return false;
    }
}

bool Client::wait_for(PacketType type, Packet& out, int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        Packet p;
        while (reader_.next(p) == PacketReader::Status::Ok) {
            if (p.type == type) {
                out = std::move(p);
                return true;
            }
            if (!handle(p)) return false;
        }
        const auto left =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) return false;
        if (!read_some(static_cast<int>(left))) return false;
    }
}

bool Client::keepalive() {
    if (!sock_.valid()) return false;
    if (cfg_.keepalive_s == 0) return true;
    if (std::chrono::steady_clock::now() - last_send_ < std::chrono::milliseconds(cfg_.keepalive_s * 500)) return true;
    std::vector<std::uint8_t> pkt;
    encode_pingreq(pkt);
    return send_bytes(pkt);
}

std::vector<std::uint16_t> Client::take_pubacks() { return std::exchange(pubacks_, {}); }
std::vector<Message> Client::take_messages() { return std::exchange(messages_, {}); }

}  // namespace etg::mqtt
