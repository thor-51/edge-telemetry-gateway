// Fuzz target: the MQTT PacketReader and packet parsers on arbitrary bytes
// (what a broker - or anything pretending to be one - might send).
//
// Invariants: the reader never claims more bytes than it was given, and any
// PUBLISH it parses re-encodes to a packet that parses back identically.
#include <cstdint>
#include <cstdlib>
#include <vector>

#include "etg/mqtt.hpp"

using namespace etg::mqtt;

static void check(bool ok) {
    if (!ok) std::abort();
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 1) return 0;
    const std::size_t chunk = static_cast<std::size_t>(data[0] % 64) + 1;
    data += 1;
    size -= 1;

    PacketReader reader;
    Packet p;
    std::size_t consumed = 0;
    for (std::size_t off = 0; off < size; off += chunk) {
        reader.feed(data + off, size - off < chunk ? size - off : chunk);
        for (;;) {
            const std::size_t before = reader.buffered();
            const auto st = reader.next(p);
            if (st == PacketReader::Status::Malformed) return 0;
            if (st == PacketReader::Status::NeedMore) break;
            // A packet is 1 type byte + a 1-4 byte length + the body.
            const std::size_t used = before - reader.buffered();
            check(used >= 2 + p.body.size() && used <= 5 + p.body.size());
            consumed += used;
            check(p.type != static_cast<PacketType>(0) && p.type != static_cast<PacketType>(15));

            bool present = false;
            std::uint8_t code = 0, qos = 0;
            std::uint16_t id = 0;
            parse_connack(p, present, code);
            parse_puback(p, id);
            parse_suback(p, id, qos);
            Message m;
            if (parse_publish(p, m)) {
                check(m.qos <= 2);
                if (m.qos > 1) continue;  // QoS 2 is parsed but never produced by this client
                std::vector<std::uint8_t> again;
                encode_publish(m.topic, m.payload.data(), m.payload.size(), m.qos, m.retain, m.dup, m.packet_id, again);
                PacketReader r2;
                r2.feed(again.data(), again.size());
                Packet p2;
                check(r2.next(p2) == PacketReader::Status::Ok);
                Message m2;
                check(parse_publish(p2, m2));
                check(m2.topic == m.topic && m2.payload == m.payload && m2.qos == m.qos && m2.retain == m.retain &&
                      m2.dup == m.dup && m2.packet_id == m.packet_id);
            }
        }
    }
    check(consumed + reader.buffered() == size);
    return 0;
}
