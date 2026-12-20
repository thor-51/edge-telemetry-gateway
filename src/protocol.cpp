#include "etg/protocol.hpp"

#include <cstring>

#include "etg/crc32.hpp"

namespace etg::proto {

const char* to_string(SensorKind k) noexcept {
    switch (k) {
        case SensorKind::Temperature: return "temperature";
        case SensorKind::Humidity: return "humidity";
        case SensorKind::Pressure: return "pressure";
        case SensorKind::AccelX: return "accel_x";
        case SensorKind::AccelY: return "accel_y";
        case SensorKind::AccelZ: return "accel_z";
    }
    return "unknown";
}

namespace {

// Explicit little-endian helpers: no type punning, no alignment assumptions.
inline void put_u8(std::uint8_t* p, std::uint8_t v) noexcept { p[0] = v; }
inline void put_u16(std::uint8_t* p, std::uint16_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v);
    p[1] = static_cast<std::uint8_t>(v >> 8);
}
inline void put_u32(std::uint8_t* p, std::uint32_t v) noexcept {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<std::uint8_t>(v >> (8 * i));
}
inline void put_u64(std::uint8_t* p, std::uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<std::uint8_t>(v >> (8 * i));
}
inline std::uint16_t get_u16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}
inline std::uint32_t get_u32(const std::uint8_t* p) noexcept {
    std::uint32_t v = 0;
    for (int i = 3; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
inline std::uint64_t get_u64(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
inline std::uint32_t float_bits(float f) noexcept {
    static_assert(sizeof(float) == 4, "float32 required");
    std::uint32_t u;
    std::memcpy(&u, &f, sizeof u);
    return u;
}
inline float bits_float(std::uint32_t u) noexcept {
    float f;
    std::memcpy(&f, &u, sizeof f);
    return f;
}

constexpr std::uint8_t kMagicLo = static_cast<std::uint8_t>(kMagic & 0xFF);
constexpr std::uint8_t kMagicHi = static_cast<std::uint8_t>(kMagic >> 8);

}  // namespace

const char* to_string(DecodeStatus s) noexcept {
    switch (s) {
        case DecodeStatus::Ok: return "ok";
        case DecodeStatus::NeedMore: return "need_more";
        case DecodeStatus::BadMagic: return "bad_magic";
        case DecodeStatus::BadVersion: return "bad_version";
        case DecodeStatus::BadType: return "bad_type";
        case DecodeStatus::BadLength: return "bad_length";
        case DecodeStatus::BadCrc: return "bad_crc";
    }
    return "unknown";
}

std::size_t encode_frame(const FrameHeader& header, const Reading* records, std::size_t count,
                         std::uint8_t* out, std::size_t out_capacity) noexcept {
    if (count > kMaxRecords) return 0;
    const std::size_t total = frame_size_for(count);
    if (out == nullptr || out_capacity < total) return 0;
    if (count > 0 && records == nullptr) return 0;

    put_u16(out + 0, kMagic);
    put_u8(out + 2, kVersion);
    put_u8(out + 3, static_cast<std::uint8_t>(header.type));
    put_u16(out + 4, header.device_id);
    put_u16(out + 6, header.session_id);
    put_u32(out + 8, header.seq);
    put_u16(out + 12, static_cast<std::uint16_t>(count));
    put_u16(out + 14, static_cast<std::uint16_t>(count * kRecordSize));

    std::uint8_t* p = out + kHeaderSize;
    for (std::size_t i = 0; i < count; ++i, p += kRecordSize) {
        const Reading& r = records[i];
        put_u64(p + 0, r.timestamp_us);
        put_u32(p + 8, float_bits(r.value));
        put_u16(p + 12, r.sensor_id);
        put_u8(p + 14, static_cast<std::uint8_t>(r.kind));
        put_u8(p + 15, 0);
    }
    put_u32(p, crc32(out, total - kTrailerSize));
    return total;
}

DecodeStatus decode_frame(const std::uint8_t* data, std::size_t len, DecodedFrame& out) noexcept {
    // Reject as early as possible so the stream decoder can resync quickly.
    if (len < 1) return DecodeStatus::NeedMore;
    if (data[0] != kMagicLo) return DecodeStatus::BadMagic;
    if (len < 2) return DecodeStatus::NeedMore;
    if (data[1] != kMagicHi) return DecodeStatus::BadMagic;
    if (len < 3) return DecodeStatus::NeedMore;
    if (data[2] != kVersion) return DecodeStatus::BadVersion;
    if (len < 4) return DecodeStatus::NeedMore;
    const std::uint8_t type = data[3];
    if (type != static_cast<std::uint8_t>(FrameType::Data) &&
        type != static_cast<std::uint8_t>(FrameType::Heartbeat) &&
        type != static_cast<std::uint8_t>(FrameType::Ack) &&
        type != static_cast<std::uint8_t>(FrameType::Nack)) {
        return DecodeStatus::BadType;
    }
    if (len < kHeaderSize) return DecodeStatus::NeedMore;

    const std::uint16_t count = get_u16(data + 12);
    const std::uint16_t payload_len = get_u16(data + 14);
    if (count > kMaxRecords || payload_len != count * kRecordSize) {
        return DecodeStatus::BadLength;
    }
    const std::size_t total = frame_size_for(count);
    if (len < total) return DecodeStatus::NeedMore;

    const std::uint32_t expected = get_u32(data + total - kTrailerSize);
    if (crc32(data, total - kTrailerSize) != expected) return DecodeStatus::BadCrc;

    out.header.type = static_cast<FrameType>(type);
    out.header.device_id = get_u16(data + 4);
    out.header.session_id = get_u16(data + 6);
    out.header.seq = get_u32(data + 8);
    out.header.record_count = count;

    const std::uint8_t* p = data + kHeaderSize;
    for (std::size_t i = 0; i < count; ++i, p += kRecordSize) {
        Reading& r = out.records[i];
        r.timestamp_us = get_u64(p + 0);
        r.value = bits_float(get_u32(p + 8));
        r.sensor_id = get_u16(p + 12);
        r.kind = static_cast<SensorKind>(p[14]);
    }
    out.frame_size = total;
    return DecodeStatus::Ok;
}

std::size_t StreamDecoder::find_valid_frame_after(const std::uint8_t* start, std::size_t avail,
                                                  DecodedFrame& scratch) noexcept {
    for (std::size_t pos = 1; pos + kHeaderSize + kTrailerSize <= avail; ++pos) {
        const void* hit = std::memchr(start + pos, kMagicLo, avail - pos);
        if (hit == nullptr) return 0;
        pos = static_cast<std::size_t>(static_cast<const std::uint8_t*>(hit) - start);
        if (decode_frame(start + pos, avail - pos, scratch) == DecodeStatus::Ok) return pos;
    }
    return 0;
}

void StreamDecoder::compact() noexcept {
    if (begin_ == 0) return;
    const std::size_t n = end_ - begin_;
    if (n > 0) std::memmove(buf_.data(), buf_.data() + begin_, n);
    begin_ = 0;
    end_ = n;
}

std::size_t StreamDecoder::feed(const std::uint8_t* data, std::size_t len) noexcept {
    compact();
    const std::size_t space = buf_.size() - end_;
    const std::size_t n = len < space ? len : space;
    if (n > 0) {
        std::memcpy(buf_.data() + end_, data, n);
        end_ += n;
    }
    return n;
}

DecodeStatus StreamDecoder::next(DecodedFrame& out) noexcept {
    while (begin_ < end_) {
        const std::uint8_t* start = buf_.data() + begin_;
        const std::size_t avail = end_ - begin_;

        if (start[0] != kMagicLo) {
            // Fast scan to the next possible frame start.
            const void* hit = std::memchr(start, kMagicLo, avail);
            const std::size_t skip =
                hit ? static_cast<std::size_t>(static_cast<const std::uint8_t*>(hit) - start) : avail;
            bytes_skipped_ += skip;
            begin_ += skip;
            continue;
        }

        const DecodeStatus st = decode_frame(start, avail, out);
        switch (st) {
            case DecodeStatus::Ok:
                begin_ += out.frame_size;
                return DecodeStatus::Ok;
            case DecodeStatus::NeedMore: {
                // The candidate at begin_ is incomplete, so its CRC is still
                // unchecked: it may be a fake header left by a corrupt frame,
                // claiming a payload that overlaps real frames. A real frame
                // cannot start inside another real frame, so if a complete,
                // CRC-valid frame starts inside the buffered bytes, the
                // candidate is fake. Without this check, a stream that ends
                // inside the fake's claimed length would hide those frames
                // until more bytes arrived, possibly forever.
                const std::size_t real = find_valid_frame_after(start, avail, out);
                if (real != 0) {
                    ++header_errors_;
                    bytes_skipped_ += real;
                    begin_ += real;
                    continue;
                }
                compact();
                return DecodeStatus::NeedMore;
            }
            case DecodeStatus::BadCrc:
                ++crc_errors_;
                break;
            case DecodeStatus::BadMagic:
                // First byte matched but the second did not: noise, not a frame.
                break;
            default:
                ++header_errors_;
                break;
        }
        // Resync: drop one byte and look for the next magic.
        ++bytes_skipped_;
        ++begin_;
    }
    begin_ = end_ = 0;
    return DecodeStatus::NeedMore;
}

}  // namespace etg::proto
