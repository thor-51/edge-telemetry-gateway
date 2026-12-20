// The edge gateway: a producer thread samples sensors into a lock-free ring
// buffer, and a sender thread drains it, batches readings into frames and
// ships them to the collector.
//
//   [SensorBank] -> producer thread -> SpscRingBuffer -> sender thread -> Transport -> network
//
// Backpressure: if the link is slow or down, the sender stops draining, the
// ring fills, and the producer applies the overflow policy (drop newest, or
// block). Nothing on this path allocates after start().
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "etg/protocol.hpp"
#include "etg/retransmit_window.hpp"
#include "etg/ring_buffer.hpp"
#include "etg/transport.hpp"
#include "etg/udp_auth.hpp"

namespace etg {

inline constexpr std::size_t kRingCapacity = 8192;  // readings (16 B each -> 128 KiB)

enum class OverflowPolicy {
    DropNewest,  // never stall sampling; count what was lost
    Block,       // wait for space; sampling slows to the link's pace
};

struct GatewayConfig {
    Proto proto = Proto::Tcp;
    std::string host = "127.0.0.1";
    std::uint16_t port = 9000;
    std::uint16_t device_id = 1;
    std::uint16_t session_id = 0;      // 0 = pick a random one
    std::uint32_t rate_hz = 1000;      // total readings/s across sensors; 0 = as fast as possible
    std::uint32_t num_sensors = 4;
    std::uint64_t max_readings = 0;    // stop producing after this many; 0 = unlimited
    std::size_t batch_size = proto::kMaxRecords;  // records per frame, 1..64
    std::uint32_t flush_us = 2000;     // send a partial frame after this long
    std::uint32_t heartbeat_ms = 1000; // idle heartbeat interval; 0 = off
    OverflowPolicy overflow = OverflowPolicy::DropNewest;
    std::uint32_t backoff_initial_ms = 100;
    std::uint32_t backoff_max_ms = 5000;
    // Application-level ACKs (TCP only). The gateway keeps sent frames in a
    // fixed window until the collector acknowledges them, resends them after
    // a reconnect, and treats ack_timeout_ms without progress as a dead link.
    // Needs a collector that sends ACKs (both bundled collectors do).
    bool ack = true;
    std::uint32_t ack_timeout_ms = 2000;
    // Retransmit window size in frames (1..4096). Throughput over a link is
    // capped at window x 64 records per round trip, so size it to the
    // link's bandwidth x RTT. Memory: ~1 KiB per frame, allocated at start.
    std::size_t window_frames = kRetransmitFrames;
    int connect_timeout_ms = 1000;
    int send_timeout_ms = 2000;
    // Mutual TLS (TCP only; nullptr = plaintext). Created once with
    // tls::Context::create(Role::Client, ...). The collector's certificate
    // must match tls_server_name, or `host` if that is empty.
    std::shared_ptr<const tls::Context> tls;
    std::string tls_server_name;
    // UDP only: authenticate every datagram with this device's key
    // (HMAC-SHA256, see udp_auth.hpp). The collector must have the same key.
    bool udp_auth = false;
    udp_auth::Key udp_key{};
    // Fault injection (for tests and demos).
    double inject_drop_rate = 0.0;     // fraction of frames silently not sent
    double inject_corrupt_rate = 0.0;  // fraction of frames with one bit flipped
    std::uint64_t seed = 0;            // 0 = derive from device_id
};

struct GatewayStats {
    std::uint64_t produced = 0;
    std::uint64_t dropped_overflow = 0;
    std::uint64_t frames_sent = 0;
    std::uint64_t records_sent = 0;
    std::uint64_t bytes_sent = 0;
    std::uint64_t heartbeats_sent = 0;
    std::uint64_t send_errors = 0;
    std::uint64_t connects = 0;
    std::uint64_t reconnects = 0;
    std::uint64_t injected_drops = 0;
    std::uint64_t injected_drop_records = 0;
    std::uint64_t injected_corruptions = 0;
    std::uint64_t injected_corrupt_records = 0;
    std::size_t ring_high_water = 0;
    std::uint64_t acks_received = 0;        // ACKs that released at least one frame
    std::uint64_t frames_retransmitted = 0;
    std::uint64_t ack_timeouts = 0;
    std::uint64_t window_full_stalls = 0;   // times sending paused for a full window
    std::uint64_t nack_resends = 0;         // single frames resent on a NACK
    std::uint64_t tls_handshakes = 0;       // successful TLS handshakes
    std::uint64_t tls_failures = 0;         // connects that failed in the TLS handshake
    std::uint64_t tls_handshake_us_total = 0;
    std::uint64_t tls_handshake_us_max = 0;
};

class Gateway {
public:
    explicit Gateway(GatewayConfig cfg);
    ~Gateway();
    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;

    void start();
    // Stops sampling, gives the sender up to drain_timeout_ms to flush what is
    // buffered, then stops it and joins both threads. Idempotent.
    void stop(std::uint32_t drain_timeout_ms = 1000);

    // True once the producer has hit max_readings and the sender has flushed
    // everything it could.
    bool finished() const noexcept { return sender_done_.load(std::memory_order_acquire); }

    GatewayStats stats() const noexcept;
    const GatewayConfig& config() const noexcept { return cfg_; }
    // Why the most recent TLS handshake failed ("" if none has). For logs.
    std::string last_tls_error() const;

private:
    void producer_loop();
    void sender_loop();
    bool sleep_unless_stopped(std::uint32_t ms) const;
    // Reads pending ACKs and releases acknowledged frames. Returns false if
    // the connection turned out to be closed.
    bool poll_acks(Transport& transport, std::uint64_t& last_progress_us);
    // Resends every unacknowledged frame after a reconnect.
    bool resend_window(Transport& transport);

    // Event-driven idling (sender thread). Sleeps until the ring holds at
    // least `need` more readings than the sender has taken (0 = don't wake
    // for data), `sock_fd` is readable (an ACK arrived; -1 = ignore), or
    // `max_wait_us` passes. The producer rings a pipe "doorbell" only when
    // the sender has asked for it, so the fast path costs one relaxed load.
    void idle_wait(std::uint64_t popped, std::size_t need, int sock_fd, std::uint64_t max_wait_us);
    void ring_doorbell() noexcept;

    GatewayConfig cfg_;
    SpscRingBuffer<proto::Reading, kRingCapacity> ring_;

    // Sender-thread-only state for ACK mode. The window's storage is
    // allocated once, in the constructor, at the configured size.
    RetransmitWindow window_;
    proto::StreamDecoder ack_decoder_;
    proto::DecodedFrame ack_frame_;

    // Doorbell: wake_target_ is the push count at which the producer should
    // ring (0 = sender not waiting). Socket is a plain RAII fd owner here.
    std::atomic<std::uint64_t> wake_target_{0};
    Socket doorbell_read_;
    Socket doorbell_write_;

    std::atomic<bool> stop_producing_{false};
    std::atomic<bool> hard_stop_{false};
    std::atomic<bool> producer_done_{false};
    std::atomic<bool> sender_done_{false};
    bool started_ = false;
    bool stopped_ = false;

    // Each counter has a single writer thread; relaxed is enough because
    // readers only want an approximate snapshot.
    std::atomic<std::uint64_t> produced_{0}, dropped_overflow_{0};
    std::atomic<std::uint64_t> frames_sent_{0}, records_sent_{0}, bytes_sent_{0}, heartbeats_sent_{0};
    std::atomic<std::uint64_t> send_errors_{0}, connects_{0}, reconnects_{0};
    std::atomic<std::uint64_t> injected_drops_{0}, injected_drop_records_{0};
    std::atomic<std::uint64_t> injected_corruptions_{0}, injected_corrupt_records_{0};
    std::atomic<std::size_t> ring_high_water_{0};
    std::atomic<std::uint64_t> acks_received_{0}, frames_retransmitted_{0};
    std::atomic<std::uint64_t> ack_timeouts_{0}, window_full_stalls_{0}, nack_resends_{0};
    std::atomic<std::uint64_t> tls_handshakes_{0}, tls_failures_{0};
    std::atomic<std::uint64_t> tls_handshake_us_total_{0}, tls_handshake_us_max_{0};
    mutable std::mutex tls_error_mu_;  // only taken when a handshake fails
    std::string last_tls_error_;

    std::thread producer_;
    std::thread sender_;
};

// Peak resident set size of this process in KiB (VmHWM on Linux,
// getrusage elsewhere). Includes shared libraries mapped into the process.
std::uint64_t max_rss_kib() noexcept;

// Current anonymous resident memory in KiB (heap, stacks, globals; excludes
// shared library pages). Linux only; returns 0 elsewhere.
std::uint64_t anon_rss_kib() noexcept;

// CPU time this process has used so far (user + system, all threads), in
// seconds. Divided by wall time it is the fraction of one core consumed.
double cpu_seconds() noexcept;

}  // namespace etg
