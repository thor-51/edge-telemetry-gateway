// Fixed-size window of frames that have been sent over TCP but not yet
// acknowledged by the collector. When the connection drops, everything still
// in the window is resent on the new connection, so a collector crash loses
// nothing that the gateway had already sent.
//
// Capacity is chosen at startup (--window-frames) and the storage, full-size
// frame buffers, is allocated once in the constructor and never again: the
// send path does no heap allocation, and the memory cost is known up front
// (capacity x ~1 KiB).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

#include "etg/protocol.hpp"

namespace etg {

class RetransmitWindow {
public:
    struct Slot {
        std::uint32_t seq = 0;
        std::uint16_t len = 0;
        std::uint16_t records = 0;
        bool heartbeat = false;
        bool sent_once = false;  // has this frame been transmitted at least once?
        std::array<std::uint8_t, proto::kMaxFrameSize> bytes{};
    };

    // capacity is clamped to [1, kMaxWindowFrames].
    explicit RetransmitWindow(std::size_t capacity)
        : capacity_(clamp(capacity)), slots_(std::make_unique<Slot[]>(capacity_)) {}
    RetransmitWindow(const RetransmitWindow&) = delete;
    RetransmitWindow& operator=(const RetransmitWindow&) = delete;

    static constexpr std::size_t kMaxWindowFrames = 4096;
    static constexpr std::size_t bytes_per_frame() noexcept { return sizeof(Slot); }

    std::size_t capacity() const noexcept { return capacity_; }
    std::size_t size() const noexcept { return count_; }
    bool empty() const noexcept { return count_ == 0; }
    bool full() const noexcept { return count_ == capacity_; }

    // Copies a frame in as the newest entry. Precondition: !full().
    // Frames must be pushed in increasing seq order.
    Slot& push(std::uint32_t seq, const std::uint8_t* frame, std::size_t len, std::uint16_t records,
               bool heartbeat) noexcept {
        Slot& s = slots_[(head_ + count_) % capacity_];
        s.seq = seq;
        s.len = static_cast<std::uint16_t>(len);
        s.records = records;
        s.heartbeat = heartbeat;
        s.sent_once = false;
        std::memcpy(s.bytes.data(), frame, len);
        ++count_;
        return s;
    }

    // Cumulative ACK: drops every frame whose seq comes before next_seq.
    // Returns how many frames were released. Stale ACKs release nothing.
    std::size_t ack(std::uint32_t next_seq) noexcept {
        std::size_t released = 0;
        while (count_ > 0 && proto::seq_before(slots_[head_].seq, next_seq)) {
            head_ = (head_ + 1) % capacity_;
            --count_;
            ++released;
        }
        return released;
    }

    // The unacknowledged frame with this seq, or nullptr (already ACKed, or
    // never sent). Linear scan: the window is small and this runs only when
    // the collector NACKs a frame.
    Slot* find(std::uint32_t seq) noexcept {
        for (std::size_t i = 0; i < count_; ++i) {
            Slot& s = at(i);
            if (s.seq == seq) return &s;
        }
        return nullptr;
    }

    // i = 0 is the oldest unacknowledged frame.
    Slot& at(std::size_t i) noexcept { return slots_[(head_ + i) % capacity_]; }
    const Slot& at(std::size_t i) const noexcept { return slots_[(head_ + i) % capacity_]; }

private:
    static std::size_t clamp(std::size_t n) noexcept {
        return n < 1 ? 1 : (n > kMaxWindowFrames ? kMaxWindowFrames : n);
    }

    std::size_t capacity_;
    std::unique_ptr<Slot[]> slots_;
    std::size_t head_ = 0;
    std::size_t count_ = 0;
};

// Default window: 64 frames (~67 KiB), enough for loopback and LAN links.
inline constexpr std::size_t kRetransmitFrames = 64;

}  // namespace etg
