// Authenticated UDP frames: HMAC-SHA256 with a key per device.
//
// TLS protects the TCP link; UDP has no connection to run it over. Instead,
// each datagram carries a trailer after the normal frame:
//
//   [ frame: header | records | CRC ][ timestamp_ms: u64 LE ][ tag: 16 bytes ]
//
// tag = first 16 bytes of HMAC-SHA256(device key, "etg-udp-v1" | frame |
// timestamp). The collector finds the key by the frame's device_id, so a
// device can only send as itself, and any change to the frame, the
// timestamp or the tag makes the datagram fail.
//
// Replays: within one collector's lifetime, the per-session sequence
// tracking drops any frame it has already accepted. The timestamp covers a
// restart, which forgets that state: frames older than max_age, from before
// the collector started, or too far in the future are rejected. That needs
// device clocks within max_skew of the collector's (NTP).
//
// Not encrypted: UDP telemetry is still readable on the wire.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>

namespace etg::udp_auth {

// True when built with OpenSSL (ETG_TLS=ON).
bool available() noexcept;

inline constexpr std::size_t kKeySize = 32;
inline constexpr std::size_t kTagSize = 16;  // 128-bit truncated HMAC
inline constexpr std::size_t kTrailerSize = 8 + kTagSize;
using Key = std::array<std::uint8_t, kKeySize>;

// Key files are text, one key per line: "<device id> <64 hex digits>".
// Blank lines and '#' comments are allowed. Like SSH, a file that other
// users can read or write is refused.
bool load_keys(const std::string& path, std::map<std::uint16_t, Key>& out, std::string* err);

class Mac;  // a reusable HMAC-SHA256 context bound to one key (OpenSSL)

// Gateway side. Not thread-safe: one per sender thread.
class Signer {
public:
    explicit Signer(const Key& key);
    ~Signer();
    Signer(const Signer&) = delete;
    Signer& operator=(const Signer&) = delete;

    // Appends the trailer to the frame in buf[0, frame_len). buf must have
    // room for frame_len + kTrailerSize bytes. Returns the datagram length,
    // or 0 on failure.
    std::size_t seal(std::uint8_t* buf, std::size_t frame_len, std::size_t cap, std::uint64_t now_ms) noexcept;

private:
    std::unique_ptr<Mac> mac_;
};

enum class Verdict {
    Ok,
    Malformed,      // too short to hold a header and a trailer
    UnknownDevice,  // no key for the device_id it claims
    BadTag,         // forged, damaged, or signed with another key
    Stale,          // older than max_age, or from before the collector started
    Future,         // timestamp too far ahead of the collector's clock
};
const char* to_string(Verdict v) noexcept;

struct VerifierConfig {
    std::uint64_t max_age_ms = 30000;
    std::uint64_t max_skew_ms = 5000;
    std::uint64_t not_before_ms = 0;  // collector start time; older frames are replays
};

// Collector side. Not thread-safe: one per receive thread.
class Verifier {
public:
    Verifier(const std::map<std::uint16_t, Key>& keys, VerifierConfig cfg);
    ~Verifier();
    Verifier(const Verifier&) = delete;
    Verifier& operator=(const Verifier&) = delete;

    // Checks a datagram. On Ok, frame_len is the length of the frame inside
    // it (the bytes before the trailer), ready for proto::decode_frame.
    // The tag is checked before the timestamp is trusted.
    Verdict verify(const std::uint8_t* data, std::size_t len, std::uint64_t now_ms, std::size_t& frame_len) noexcept;

    std::size_t key_count() const noexcept { return macs_.size(); }

private:
    std::map<std::uint16_t, std::unique_ptr<Mac>> macs_;
    VerifierConfig cfg_;
};

// Milliseconds since the Unix epoch (system clock): the trailer's timestamp.
std::uint64_t wall_clock_ms() noexcept;

}  // namespace etg::udp_auth
