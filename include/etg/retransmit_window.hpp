// Fixed-size window of frames that have been sent over TCP but not yet
// acknowledged by the collector. When the connection drops, everything still
// in the window is resent on the new connection, so a collector crash loses
// nothing that the gateway had already sent.
//
// Storage is a std::array of full-size frame buffers: no heap use, and the
// worst-case memory cost is known at compile time (N x ~1 KiB).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "etg/protocol.hpp"

namespace etg {

template <std::size_t N>
class RetransmitWindowN {
    static_assert(N >= 1, "window needs at least one slot");

public:
    struct Slot {
        std::uint32_t seq = 0;
        std::uint16_t len = 0;
        std::uint16_t records = 0;
        bool heartbeat = false;
        bool sent_once = false;  // has this frame been transmitted at least once?
        std::array<std::uint8_t, proto::kMaxFrameSize> bytes{};
    };

    static constexpr std::size_t capacity() noexcept { return N; }
    std::size_t size() const noexcept { return count_; }
    bool empty() const noexcept { return count_ == 0; }
    bool full() const noexcept { return count_ == N; }

    // Copies a frame in as the newest entry. Precondition: !full().
    // Frames must be pushed in increasing seq order.
    Slot& push(std::uint32_t seq, const std::uint8_t* frame, std::size_t len, std::uint16_t records,
               bool heartbeat) noexcept {
        Slot& s = slots_[(head_ + count_) % N];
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
            head_ = (head_ + 1) % N;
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
    Slot& at(std::size_t i) noexcept { return slots_[(head_ + i) % N]; }
    const Slot& at(std::size_t i) const noexcept { return slots_[(head_ + i) % N]; }

private:
    std::array<Slot, N> slots_{};
    std::size_t head_ = 0;
    std::size_t count_ = 0;
};

inline constexpr std::size_t kRetransmitFrames = 64;  // ~67 KiB
using RetransmitWindow = RetransmitWindowN<kRetransmitFrames>;

}  // namespace etg
