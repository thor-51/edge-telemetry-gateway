// Compact binary wire protocol between the edge gateway and the collector.
//
// Every frame is: 16-byte header | payload (N x 16-byte records) | CRC-32.
// All multi-byte fields are little-endian and are written byte by byte, so the
// encoding does not depend on host endianness or struct padding.
//
// Header (16 bytes)
//   off  size  field
//   0    2     magic        0x4754 ("TG" on the wire)
//   2    1     version      1
//   3    1     type         1 = DATA, 2 = HEARTBEAT, 3 = ACK, 4 = NACK
//   4    2     device_id    which edge device sent this
//   6    2     session_id   random per gateway start; lets the collector tell
//                           a restarted gateway (seq back to 0) from duplicates
//   8    4     seq          frame sequence number, +1 per frame. In an ACK
//                           (collector -> gateway) it is the next seq the
//                           collector expects: every earlier frame of that
//                           (device_id, session_id) has been received.
//                           In a NACK (collector -> gateway) it is one
//                           specific seq the collector is missing and
//                           asks to have resent.
//   12   2     record_count number of records in the payload (<= 64)
//   14   2     payload_len  must equal record_count * 16
//
// Record (16 bytes)
//   0    8     timestamp_us  sample time, microseconds (monotonic clock)
//   8    4     value         IEEE-754 float32
//   12   2     sensor_id
//   14   1     kind          SensorKind
//   15   1     reserved      0
//
// Trailer (4 bytes)
//   CRC-32 over header + payload.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace etg::proto {

inline constexpr std::uint16_t kMagic = 0x4754;
inline constexpr std::uint8_t kVersion = 1;
inline constexpr std::size_t kHeaderSize = 16;
inline constexpr std::size_t kRecordSize = 16;
inline constexpr std::size_t kTrailerSize = 4;
inline constexpr std::size_t kMaxRecords = 64;
inline constexpr std::size_t kMaxPayload = kMaxRecords * kRecordSize;
inline constexpr std::size_t kMaxFrameSize = kHeaderSize + kMaxPayload + kTrailerSize;

enum class FrameType : std::uint8_t { Data = 1, Heartbeat = 2, Ack = 3, Nack = 4 };

// True if sequence number a comes before b, allowing for 32-bit wrap-around
// (serial number arithmetic, as in TCP).
constexpr bool seq_before(std::uint32_t a, std::uint32_t b) noexcept {
    return static_cast<std::int32_t>(a - b) < 0;
}

enum class SensorKind : std::uint8_t {
    Temperature = 1,  // degrees C
    Humidity = 2,     // percent RH
    Pressure = 3,     // hPa
    AccelX = 4,       // m/s^2
    AccelY = 5,
    AccelZ = 6,
};

// Lower-case name ("temperature", "accel_x"), as used in MQTT and metrics.
const char* to_string(SensorKind k) noexcept;

struct Reading {
    std::uint64_t timestamp_us = 0;
    float value = 0.0f;
    std::uint16_t sensor_id = 0;
    SensorKind kind = SensorKind::Temperature;
};

struct FrameHeader {
    FrameType type = FrameType::Data;
    std::uint16_t device_id = 0;
    std::uint16_t session_id = 0;
    std::uint32_t seq = 0;
    std::uint16_t record_count = 0;
};

struct DecodedFrame {
    FrameHeader header;
    std::array<Reading, kMaxRecords> records{};
    std::size_t frame_size = 0;  // bytes consumed from the input
};

enum class DecodeStatus {
    Ok,
    NeedMore,    // input is a valid prefix so far; wait for more bytes
    BadMagic,
    BadVersion,
    BadType,
    BadLength,   // record_count / payload_len inconsistent or too large
    BadCrc,
};

const char* to_string(DecodeStatus s) noexcept;

constexpr std::size_t frame_size_for(std::size_t record_count) noexcept {
    return kHeaderSize + record_count * kRecordSize + kTrailerSize;
}

// Encodes one frame into out. header.record_count is ignored; `count` is
// used. Returns the number of bytes written, or 0 if count > kMaxRecords or
// out_capacity is too small. Never allocates.
std::size_t encode_frame(const FrameHeader& header, const Reading* records, std::size_t count,
                         std::uint8_t* out, std::size_t out_capacity) noexcept;

// Decodes one frame that starts at data[0]. Never allocates.
DecodeStatus decode_frame(const std::uint8_t* data, std::size_t len, DecodedFrame& out) noexcept;

// Reassembles frames from a byte stream (TCP), where a read may return half a
// frame or several frames. On a corrupt frame it skips one byte and searches
// for the next magic, so one bad frame does not poison the connection.
// The buffer is a fixed std::array; no heap use.
class StreamDecoder {
public:
    static constexpr std::size_t kBufferSize = 4 * kMaxFrameSize;

    // Copies as many bytes as fit and returns how many were taken. Callers
    // should drain frames with next() and feed the rest.
    std::size_t feed(const std::uint8_t* data, std::size_t len) noexcept;

    // Returns Ok with a frame in `out`, or NeedMore when the buffer holds no
    // complete frame. Errors are counted, skipped and not returned.
    DecodeStatus next(DecodedFrame& out) noexcept;

    std::uint64_t crc_errors() const noexcept { return crc_errors_; }
    std::uint64_t header_errors() const noexcept { return header_errors_; }
    std::uint64_t bytes_skipped() const noexcept { return bytes_skipped_; }
    std::size_t buffered() const noexcept { return end_ - begin_; }

private:
    void compact() noexcept;
    // Offset (> 0) of the first complete, CRC-valid frame strictly after the
    // start of the buffered bytes, or 0 if there is none.
    static std::size_t find_valid_frame_after(const std::uint8_t* start, std::size_t avail,
                                              DecodedFrame& scratch) noexcept;

    std::array<std::uint8_t, kBufferSize> buf_{};
    std::size_t begin_ = 0;
    std::size_t end_ = 0;
    std::uint64_t crc_errors_ = 0;
    std::uint64_t header_errors_ = 0;
    std::uint64_t bytes_skipped_ = 0;
};

}  // namespace etg::proto
