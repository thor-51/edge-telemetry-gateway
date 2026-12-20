// Cloud-side collector: accepts frames over TCP (many gateways at once) or
// UDP, validates them, de-duplicates by (device, session, seq), detects
// gaps, and records end-to-end latency.
//
// This side is "server" code, so it uses the heap freely (per-client
// decoders, a per-device map); the embedded constraints apply to the gateway.
#pragma once

#include <atomic>
#include <deque>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "etg/event_loop.hpp"
#include "etg/protocol.hpp"
#include "etg/transport.hpp"
#include "etg/udp_auth.hpp"

namespace etg {
class MqttBridge;
}

namespace etg {

struct CollectorConfig {
    Proto proto = Proto::Tcp;
    std::string bind = "127.0.0.1";
    std::uint16_t port = 9000;  // 0 = pick an ephemeral port (tests)
    // TCP: most frames remembered past an unfilled gap before giving up on
    // it. Must exceed the largest gateway window in use (a gateway never has
    // more than one window unACKed); the default covers the 4096-frame max.
    std::size_t max_ahead = 4 * 4096;
    // Mutual TLS (TCP only; nullptr = plaintext). Created once with
    // tls::Context::create(Role::Server, ...). Every gateway must present a
    // certificate from the CA whose CN names its device ("etg-device-<id>"),
    // and may only send frames for that device.
    std::shared_ptr<const tls::Context> tls;
    // A connection that hasn't finished its TLS handshake by then is closed,
    // so idle or slow clients can't pile up.
    std::uint32_t tls_handshake_timeout_ms = 5000;
    // UDP: when non-empty, every datagram must be authenticated with its
    // device's key (see udp_auth.hpp); anything else is dropped and counted.
    std::map<std::uint16_t, udp_auth::Key> udp_keys;
    std::uint64_t udp_max_age_ms = 30000;   // older frames are rejected as replays
    std::uint64_t udp_max_skew_ms = 5000;   // allowed clock difference to devices
    // Sequence state per (device, session) that has been silent this long
    // is freed. A connected gateway sends a heartbeat every second, so only
    // sessions whose gateway is gone (usually restarted, with a new session
    // id) go idle. A few bytes are kept so a session that does come back
    // continues where it was (see max_retired_sessions). 0 = never evict.
    // With UDP keys it must exceed udp_max_age_ms + udp_max_skew_ms.
    std::uint64_t session_idle_timeout_ms = 10 * 60 * 1000;
    // Hard cap on live sessions: frames that would open a new one beyond it
    // are dropped and counted (sessions_refused). Bounds memory even when
    // sessions are invented faster than they go idle.
    std::size_t max_sessions = 1u << 18;
    // Evicted sessions remembered (next expected seq, 8 bytes of state each),
    // oldest dropped first. A session forgotten here and then resumed is
    // treated like one first seen by a restarted collector.
    std::size_t max_retired_sessions = 1u << 18;
    // TCP: how the collector waits for its connections. The default (epoll
    // on Linux, kqueue on macOS) costs per ready socket; Poll costs per open
    // socket and is kept for comparison and portability.
    Poller::Backend event_loop = Poller::best();
};

struct LatencySummary {
    std::uint64_t count = 0;
    std::uint64_t sum_us = 0;
    double mean_us = 0;
    std::uint64_t p50_us = 0, p90_us = 0, p99_us = 0, p999_us = 0, max_us = 0;
    std::uint64_t over_range = 0;  // samples above the histogram range
};

struct CollectorStats {
    std::uint64_t connections = 0;
    std::uint64_t bytes_received = 0;
    std::uint64_t frames_ok = 0;
    std::uint64_t records = 0;
    std::uint64_t heartbeats = 0;
    std::uint64_t crc_errors = 0;
    std::uint64_t header_errors = 0;
    std::uint64_t bytes_skipped = 0;
    std::uint64_t duplicate_frames = 0;
    std::uint64_t missing_frames = 0;  // seq gaps not (yet) filled
    std::uint64_t acks_sent = 0;       // TCP only
    std::uint64_t nacks_sent = 0;      // TCP only
    std::uint64_t gaps_filled = 0;     // TCP: missing frames that arrived later
    std::uint64_t tls_handshakes = 0;          // completed, with a valid device certificate
    std::uint64_t tls_handshake_failures = 0;  // rejected: bad/missing cert, protocol error, timeout
    std::uint64_t tls_handshake_timeouts = 0;  // of those, timed out
    std::uint64_t identity_violations = 0;     // frames for another device; connection closed
    std::string last_tls_error;                // why the most recent rejection happened
    std::uint64_t udp_auth_failures = 0;       // forged, damaged, or signed with the wrong key
    std::uint64_t udp_unknown_device = 0;      // no key for the device it claims to be
    std::uint64_t udp_stale = 0;               // outside the time window (replay or clock skew)
    std::uint64_t sessions_active = 0;         // sessions with sequence state now (a gauge)
    std::uint64_t sessions_evicted = 0;        // freed after session_idle_timeout_ms of silence
    std::uint64_t sessions_resumed = 0;        // evicted, then came back and continued
    std::uint64_t sessions_forgotten = 0;      // dropped from the evicted list (max_retired_sessions)
    std::uint64_t sessions_refused = 0;        // frames dropped: would have exceeded max_sessions
    std::uint64_t first_record_us = 0;
    std::uint64_t last_record_us = 0;
    LatencySummary latency;
};

// Fixed 1 us buckets up to 100 ms; enough resolution for loopback and LAN.
class LatencyHistogram {
public:
    static constexpr std::uint64_t kRangeUs = 100000;
    LatencyHistogram() : buckets_(kRangeUs, 0) {}
    void record(std::uint64_t us) noexcept;
    LatencySummary summary() const;
    // Cumulative counts at each upper bound (us), for a Prometheus
    // histogram. Samples beyond the range are only in the total (+Inf).
    std::vector<std::uint64_t> cumulative(const std::vector<std::uint64_t>& upper_bounds_us) const;

private:
    std::vector<std::uint64_t> buckets_;
    std::uint64_t count_ = 0, sum_ = 0, max_ = 0, over_ = 0;
};

// Per device, for monitoring. Created the first time a device's data is
// accepted, so with authentication on only real devices appear.
struct SensorLatest {
    bool seen = false;
    proto::SensorKind kind = proto::SensorKind::Temperature;
    float value = 0.0f;
};

struct DeviceStats {
    std::uint64_t frames = 0;
    std::uint64_t records = 0;
    std::uint64_t heartbeats = 0;
    std::uint64_t duplicate_frames = 0;
    std::uint64_t missing_frames = 0;
    std::uint64_t last_seen_us = 0;     // steady clock, like the latency timestamps
    std::vector<SensorLatest> sensors;  // latest value, indexed by sensor id
};

// Sensor ids above this aren't tracked for latest values, so one device
// can't make the table grow without bound.
inline constexpr std::size_t kMaxTrackedSensors = 256;

// Upper bounds (us) of the latency histogram exported to Prometheus.
inline const std::vector<std::uint64_t>& latency_bucket_bounds_us() {
    static const std::vector<std::uint64_t> b = {50, 100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000, 100000};
    return b;
}

class Collector {
public:
    explicit Collector(CollectorConfig cfg);
    Collector(const Collector&) = delete;
    Collector& operator=(const Collector&) = delete;

    // Binds the socket. Returns false and fills err on failure.
    bool open(std::string* err = nullptr);
    std::uint16_t port() const noexcept { return bound_port_; }

    // Serves until `stop` is set, `expect_records` records have arrived
    // (if non-zero) or `max_duration_ms` has passed (if non-zero).
    void run(const std::atomic<bool>& stop, std::uint64_t expect_records = 0,
             std::uint64_t max_duration_ms = 0);

    // Thread-safe snapshot.
    CollectorStats stats() const;
    // Snapshot of per-device numbers (copies; for metrics, not the hot path).
    std::map<std::uint16_t, DeviceStats> devices() const;
    // Cumulative latency counts at latency_bucket_bounds_us(), plus sum and count.
    std::vector<std::uint64_t> latency_buckets() const;

    // Optional: forward every accepted data frame to this bridge (not owned;
    // set before run()).
    void set_mqtt_bridge(MqttBridge* bridge) noexcept { bridge_ = bridge; }

private:
    struct SeqState {
        std::uint32_t expected = 0;  // lowest seq not yet received
        std::uint32_t max_seen = 0;  // highest seq received
        // TCP only: seqs received after a gap, i.e. above `expected`. The
        // cumulative ACK stays at the gap until the missing frame arrives.
        std::unordered_set<std::uint32_t> ahead;
        std::uint64_t last_us = 0;  // last frame or heartbeat
    };
    struct Retired {
        std::uint32_t expected = 0;  // where the session continues
        std::uint64_t stamp = 0;     // matches its entry in retired_order_
    };
    // Frees sessions idle past the timeout; runs at most every sweep interval.
    void evict_idle(std::uint64_t now);



    struct Client;
    void run_tcp(const std::atomic<bool>& stop, std::uint64_t expect, std::uint64_t deadline_us);
    // TCP: decodes bytes from one client, records frames, sends NACKs and
    // the ACK. Returns false if the client must be disconnected.
    bool process_bytes(Client& c, const std::uint8_t* data, std::size_t n);
    void reject_tls(Client& c, std::string why, bool timeout);
    void run_udp(const std::atomic<bool>& stop, std::uint64_t expect, std::uint64_t deadline_us);
    // Records a frame and returns its (device, session) key. With hold_gaps
    // (TCP), a gap is held open and its missing seqs are appended to `nacks`;
    // without it (UDP, which never resends), gaps are skipped at once.
    std::uint32_t on_frame(const proto::DecodedFrame& f, std::uint64_t now, bool hold_gaps,
                           std::vector<std::uint32_t>* nacks);
    std::uint32_t record_frame(const proto::DecodedFrame& f, std::uint64_t now, bool hold_gaps,
                               std::vector<std::uint32_t>* nacks, bool& accepted_data);
    void send_control(Client& c, std::uint32_t key, proto::FrameType type, std::uint32_t seq);
    void flush_tls(Client& c);
    bool done(const std::atomic<bool>& stop, std::uint64_t expect, std::uint64_t deadline_us) const;

    CollectorConfig cfg_;
    MqttBridge* bridge_ = nullptr;
    Socket sock_;
    std::unique_ptr<Poller> poller_;  // TCP: created by open()
    std::uint16_t bound_port_ = 0;

    mutable std::mutex mu_;
    CollectorStats stats_;
    LatencyHistogram latency_;
    std::unordered_map<std::uint32_t, SeqState> seq_;  // key = device_id << 16 | session_id
    std::unordered_map<std::uint32_t, Retired> retired_;  // evicted sessions, same key
    std::deque<std::pair<std::uint32_t, std::uint64_t>> retired_order_;  // (key, stamp), oldest first
    std::uint64_t retired_stamp_ = 0;
    std::uint64_t next_sweep_us_ = 0;
    std::map<std::uint16_t, DeviceStats> devices_;
};

}  // namespace etg
