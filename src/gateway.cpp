#include "etg/gateway.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>

#include "etg/clock.hpp"
#include "etg/sensor.hpp"

namespace etg {

namespace {

// Counter update for a counter with exactly one writer: a plain load+store
// avoids a locked read-modify-write on every reading.
inline void bump(std::atomic<std::uint64_t>& c, std::uint64_t n = 1) noexcept {
    c.store(c.load(std::memory_order_relaxed) + n, std::memory_order_relaxed);
}

std::uint16_t random_session(std::uint64_t seed) {
    XorShift64 rng(seed ^ now_us());
    std::uint16_t s = 0;
    while (s == 0) s = static_cast<std::uint16_t>(rng.next());
    return s;
}

}  // namespace

Gateway::Gateway(GatewayConfig cfg) : cfg_(std::move(cfg)), window_(cfg_.window_frames) {
    cfg_.window_frames = window_.capacity();  // report the clamped value
    if (cfg_.seed == 0) cfg_.seed = 0x5EED0000ull + cfg_.device_id;
    if (cfg_.session_id == 0) cfg_.session_id = random_session(cfg_.seed);
    cfg_.batch_size = std::clamp<std::size_t>(cfg_.batch_size, 1, proto::kMaxRecords);
    int fds[2] = {-1, -1};
    if (::pipe(fds) == 0) {
        for (int fd : fds) ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        doorbell_read_.reset(fds[0]);
        doorbell_write_.reset(fds[1]);
    }
}

void Gateway::ring_doorbell() noexcept {
    if (!doorbell_write_.valid()) return;
    const std::uint8_t b = 1;
    // Non-blocking; if the pipe is already full the sender is waking anyway.
    [[maybe_unused]] const ssize_t n = ::write(doorbell_write_.get(), &b, 1);
}

void Gateway::idle_wait(std::uint64_t popped, std::size_t need, int sock_fd, std::uint64_t max_wait_us) {
    // Upper bound on any single wait, as a safety net: even if a wake-up
    // were lost, the sender re-checks within 10 ms instead of stalling.
    constexpr std::uint64_t kMaxWaitUs = 10000;
    if (max_wait_us > kMaxWaitUs) max_wait_us = kMaxWaitUs;
    if (max_wait_us == 0) return;
    if (need > 0) {
        wake_target_.exchange(popped + need, std::memory_order_acq_rel);  // see producer_loop
        // Re-check after arming: data may have arrived in between.
        if (ring_.size_approx() >= need || producer_done_.load(std::memory_order_acquire)) {
            wake_target_.store(0, std::memory_order_relaxed);
            return;
        }
    }
    if (hard_stop_.load(std::memory_order_acquire)) {
        wake_target_.store(0, std::memory_order_relaxed);
        return;
    }
    pollfd fds[2] = {{doorbell_read_.get(), POLLIN, 0}, {sock_fd, POLLIN, 0}};
    const nfds_t n = sock_fd >= 0 ? 2 : 1;
#if defined(__linux__)
    timespec ts{};
    ts.tv_sec = static_cast<time_t>(max_wait_us / 1000000);
    ts.tv_nsec = static_cast<long>((max_wait_us % 1000000) * 1000);
    ::ppoll(fds, n, &ts, nullptr);  // microsecond-precise timeout
#else
    ::poll(fds, n, static_cast<int>((max_wait_us + 999) / 1000));
#endif
    wake_target_.store(0, std::memory_order_relaxed);
    std::uint8_t sink[64];
    while (::read(doorbell_read_.get(), sink, sizeof sink) > 0) {
    }
}

Gateway::~Gateway() { stop(0); }

void Gateway::start() {
    if (started_) return;
    started_ = true;
    // Thread creation allocates; this happens once, before the hot path.
    sender_ = std::thread(&Gateway::sender_loop, this);
    producer_ = std::thread(&Gateway::producer_loop, this);
}

void Gateway::stop(std::uint32_t drain_timeout_ms) {
    if (!started_ || stopped_) return;
    stopped_ = true;
    stop_producing_.store(true, std::memory_order_release);
    if (producer_.joinable()) producer_.join();

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(drain_timeout_ms);
    while (!sender_done_.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    hard_stop_.store(true, std::memory_order_release);
    if (sender_.joinable()) sender_.join();
}

bool Gateway::sleep_unless_stopped(std::uint32_t ms) const {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (hard_stop_.load(std::memory_order_acquire)) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return !hard_stop_.load(std::memory_order_acquire);
}

void Gateway::producer_loop() {
    SensorBank bank(cfg_.num_sensors, cfg_.seed);
    const std::uint64_t start = now_us();
    const double rate = static_cast<double>(cfg_.rate_hz);
    std::uint64_t produced = 0;
    std::uint64_t pushed = 0;  // readings actually in the ring (excludes drops)
    std::size_t high_water = 0;

    while (!stop_producing_.load(std::memory_order_relaxed) &&
           (cfg_.max_readings == 0 || produced < cfg_.max_readings)) {
        const std::uint64_t now = now_us();

        if (cfg_.rate_hz != 0) {
            // Pace against the start time, not the previous sample, so
            // sleep jitter does not accumulate into drift.
            const auto due = static_cast<std::uint64_t>(static_cast<double>(now - start) * rate / 1e6);
            if (produced >= due) {
                const auto next_at = start + static_cast<std::uint64_t>(static_cast<double>(produced + 1) * 1e6 / rate);
                // Sleep until the next sample is due (capped so stop() stays
                // responsive), not in fixed 1 ms steps: at low rates the old
                // steps were 1,000 wake-ups a second for nothing.
                const std::uint64_t wait = next_at > now ? std::min<std::uint64_t>(next_at - now, 20000) : 0;
                if (wait > 0) std::this_thread::sleep_for(std::chrono::microseconds(wait));
                continue;
            }
        }

        const proto::Reading r = bank.next(now);
        bool in_ring = ring_.try_push(r);
        if (!in_ring) {
            if (cfg_.overflow == OverflowPolicy::DropNewest) {
                bump(dropped_overflow_);
            } else {
                while (!(in_ring = ring_.try_push(r))) {
                    if (stop_producing_.load(std::memory_order_relaxed)) break;
                    std::this_thread::yield();
                }
            }
        }
        if (in_ring) {
            ++pushed;
            // Read-modify-write, not a plain load: it pairs with the exchange
            // in idle_wait. Both are RMWs on wake_target_, so one reads from
            // the other. Either we see the sender's target, or the sender's
            // re-check is ordered after this push and sees it. A plain load
            // could be reordered before the push and both sides would miss.
            const std::uint64_t target = wake_target_.fetch_add(0, std::memory_order_acq_rel);
            if (target != 0 && pushed >= target) {
                wake_target_.store(0, std::memory_order_relaxed);
                ring_doorbell();
            }
        }
        ++produced;
        bump(produced_);

        if ((produced & 255u) == 0) {
            const std::size_t depth = ring_.size_approx();
            if (depth > high_water) {
                high_water = depth;
                ring_high_water_.store(depth, std::memory_order_relaxed);
            }
        }
    }
    producer_done_.store(true, std::memory_order_release);
    ring_doorbell();  // let the sender flush the last partial batch now
}

bool Gateway::poll_acks(Transport& transport, std::uint64_t& last_progress_us) {
    std::uint8_t buf[512];
    for (;;) {
        const long n = transport.recv_some(buf, sizeof buf);
        if (n < 0) return false;  // peer closed; reconnect path takes over
        if (n == 0) return true;
        std::size_t off = 0;
        while (off < static_cast<std::size_t>(n)) {
            off += ack_decoder_.feed(buf + off, static_cast<std::size_t>(n) - off);
            while (ack_decoder_.next(ack_frame_) == proto::DecodeStatus::Ok) {
                const proto::FrameHeader& h = ack_frame_.header;
                if (h.device_id != cfg_.device_id || h.session_id != cfg_.session_id) continue;
                if (h.type == proto::FrameType::Ack) {
                    if (window_.ack(h.seq) > 0) {
                        bump(acks_received_);
                        last_progress_us = now_us();
                    }
                } else if (h.type == proto::FrameType::Nack) {
                    // The collector rejected or never got this frame: resend
                    // just this one from the window, intact.
                    auto* slot = window_.find(h.seq);
                    if (slot == nullptr) continue;  // already ACKed (stale NACK)
                    if (transport.send_all(slot->bytes.data(), slot->len) != SendResult::Ok) return false;
                    bump(nack_resends_);
                    bump(bytes_sent_, slot->len);
                }
            }
        }
    }
}

bool Gateway::resend_window(Transport& transport) {
    for (std::size_t i = 0; i < window_.size(); ++i) {
        auto& slot = window_.at(i);
        if (transport.send_all(slot.bytes.data(), slot.len) != SendResult::Ok) return false;
        if (slot.sent_once) {
            bump(frames_retransmitted_);
        } else {
            // First transmission of a frame whose original send failed.
            slot.sent_once = true;
            if (slot.heartbeat) {
                bump(heartbeats_sent_);
            } else {
                bump(frames_sent_);
                bump(records_sent_, slot.records);
            }
        }
        bump(bytes_sent_, slot.len);
    }
    return true;
}

void Gateway::sender_loop() {
    using proto::FrameType;

    Transport transport(cfg_.proto, cfg_.host, cfg_.port, cfg_.connect_timeout_ms, cfg_.send_timeout_ms);
    if (cfg_.tls != nullptr && cfg_.proto == Proto::Tcp) transport.set_tls(cfg_.tls, cfg_.tls_server_name);
    Backoff backoff(cfg_.backoff_initial_ms, cfg_.backoff_max_ms, cfg_.seed);
    XorShift64 fault_rng(cfg_.seed ^ 0xFA017ull);
    const bool ack_mode = cfg_.ack && cfg_.proto == Proto::Tcp;
    const std::uint64_t ack_timeout_us = static_cast<std::uint64_t>(cfg_.ack_timeout_ms) * 1000;

    // All working storage is fixed-size: these arrays on this thread's
    // stack, the retransmit window and ACK decoder as Gateway members.
    std::array<proto::Reading, proto::kMaxRecords> batch{};
    std::array<std::uint8_t, proto::kMaxFrameSize> frame{};
    // Room for the UDP authentication trailer after the frame.
    std::array<std::uint8_t, proto::kMaxFrameSize + udp_auth::kTrailerSize> wire{};  // damaged copy
    std::array<std::uint8_t, proto::kMaxFrameSize + udp_auth::kTrailerSize> sealed{};
    std::unique_ptr<udp_auth::Signer> signer;  // created here, before the hot loop
    if (cfg_.udp_auth && cfg_.proto == Proto::Udp) signer = std::make_unique<udp_auth::Signer>(cfg_.udp_key);
    bool corrupt_next_send = false;
    std::size_t corrupt_pos = 0;
    std::uint8_t corrupt_mask = 0;
    // Sends a frame, applying any pending injected corruption to a copy.
    auto send_frame = [&](const std::uint8_t* bytes, std::size_t len) {
        if (signer != nullptr) {
            // frame | timestamp | tag, sealed just before sending so the
            // timestamp is as fresh as it can be.
            std::memcpy(sealed.data(), bytes, len);
            len = signer->seal(sealed.data(), len, sealed.size(), udp_auth::wall_clock_ms());
            if (len == 0) return SendResult::Failed;
            bytes = sealed.data();
        }
        if (!corrupt_next_send) return transport.send_all(bytes, len);
        corrupt_next_send = false;  // the damage happens to one transmission only
        std::memcpy(wire.data(), bytes, len);
        wire[corrupt_pos] ^= corrupt_mask;
        return transport.send_all(wire.data(), len);
    };
    std::size_t batch_n = 0;
    std::uint64_t batch_started_us = 0;
    std::size_t frame_len = 0;
    std::uint16_t frame_records = 0;
    bool pending = false;
    bool pending_is_heartbeat = false;
    bool ever_connected = false;
    bool stalled = false;
    std::uint32_t seq = 0;
    std::uint64_t last_send_us = now_us();
    std::uint64_t last_ack_progress_us = now_us();
    std::uint64_t popped = 0;  // readings taken from the ring (for idle_wait)
    const std::size_t batch_size = cfg_.batch_size;
    // While frames are unACKed, an ACK arriving is also a reason to wake.
    auto ack_socket = [&] { return ack_mode && !window_.empty() ? transport.fd() : -1; };
    const std::uint64_t heartbeat_us = static_cast<std::uint64_t>(cfg_.heartbeat_ms) * 1000;

    proto::FrameHeader header;
    header.device_id = cfg_.device_id;
    header.session_id = cfg_.session_id;

    // Whether the current connection has been acknowledged at all. Only ACK
    // progress proves the other end is a working collector: a send that
    // "succeeds" has merely reached the local socket buffer.
    bool acked_since_connect = false;

    while (!hard_stop_.load(std::memory_order_acquire)) {
        if (ack_mode && transport.connected()) {
            const std::uint64_t acks_before = acks_received_.load(std::memory_order_relaxed);
            const bool still_open = poll_acks(transport, last_ack_progress_us);
            if (acks_received_.load(std::memory_order_relaxed) != acks_before) {
                acked_since_connect = true;
                backoff.reset();
            }
            if (!still_open && !acked_since_connect) {
                // Closed before acknowledging anything (a peer that refuses
                // us): back off, or this becomes a reconnect storm. A link
                // that was working and dropped is retried at once.
                if (!sleep_unless_stopped(backoff.next_delay_ms())) break;
            }
            // Frames outstanding but no ACK progress for too long: the link
            // or the collector is stuck. Reconnect, which resends the window.
            if (transport.connected() && !window_.empty() && now_us() - last_ack_progress_us > ack_timeout_us) {
                bump(ack_timeouts_);
                transport.close();
            }
        }

        const bool window_full = ack_mode && window_.full();
        if (window_full && !stalled) bump(window_full_stalls_);
        stalled = window_full;

        if (!pending && !window_full) {
            if (batch_n < batch_size) {
                const std::size_t got = ring_.pop_bulk(batch.data() + batch_n, batch_size - batch_n);
                if (got > 0 && batch_n == 0) batch_started_us = now_us();
                batch_n += got;
                popped += got;
            }
            const std::uint64_t now = now_us();
            // Read producer_done before checking emptiness: if it is done and
            // the ring is empty afterwards, no more data can arrive.
            const bool producer_done = producer_done_.load(std::memory_order_acquire);
            const bool ring_empty = ring_.empty_approx();

            const bool emit = batch_n == batch_size ||
                              (batch_n > 0 && now - batch_started_us >= cfg_.flush_us) ||
                              (batch_n > 0 && producer_done && ring_empty);
            if (emit) {
                header.type = FrameType::Data;
                header.seq = seq++;
                frame_len = proto::encode_frame(header, batch.data(), batch_n, frame.data(), frame.size());
                frame_records = static_cast<std::uint16_t>(batch_n);
                batch_n = 0;
                pending = true;
                pending_is_heartbeat = false;

                // Fault injection happens once per frame, before the first
                // send attempt, so retries resend the same bytes.
                if (cfg_.inject_drop_rate > 0.0 && fault_rng.uniform() < cfg_.inject_drop_rate) {
                    bump(injected_drops_);
                    bump(injected_drop_records_, frame_records);
                    pending = false;
                    continue;
                }
                if (cfg_.inject_corrupt_rate > 0.0 && fault_rng.uniform() < cfg_.inject_corrupt_rate) {
                    // Damage one bit in the payload/CRC region on this
                    // frame's first transmission only, the way a bad link
                    // would: the sender's copy (and so any retransmission)
                    // stays intact. Corrupting the stored copy instead made
                    // a corrupted final frame unrecoverable in ACK mode.
                    const std::size_t lo = proto::kHeaderSize;
                    corrupt_pos = lo + static_cast<std::size_t>(fault_rng.next() % (frame_len - lo));
                    corrupt_mask = static_cast<std::uint8_t>(1u << (fault_rng.next() % 8));
                    corrupt_next_send = true;
                    bump(injected_corruptions_);
                    bump(injected_corrupt_records_, frame_records);
                }
            } else if (batch_n == 0) {
                // Done once everything is flushed and, in ACK mode, acknowledged.
                if (producer_done && ring_empty && (!ack_mode || window_.empty())) break;
                if (heartbeat_us != 0 && now - last_send_us >= heartbeat_us) {
                    header.type = FrameType::Heartbeat;
                    header.seq = seq++;
                    frame_len = proto::encode_frame(header, nullptr, 0, frame.data(), frame.size());
                    frame_records = 0;
                    pending = true;
                    pending_is_heartbeat = true;
                } else if (!ack_mode || window_.empty() || transport.connected()) {
                    // Nothing to send: sleep until a reading arrives, the
                    // heartbeat is due, or (ACK mode) an ACK or its timeout.
                    std::uint64_t wait = 10000;
                    if (heartbeat_us != 0) wait = std::min(wait, last_send_us + heartbeat_us - now);
                    if (ack_mode && !window_.empty()) {
                        const std::uint64_t due = last_ack_progress_us + ack_timeout_us;
                        wait = std::min<std::uint64_t>(wait, due > now ? due - now : 0);
                    }
                    idle_wait(popped, 1, ack_socket(), wait);
                    continue;
                }
                // else: unacknowledged frames and no connection; fall through
                // to reconnect so they get resent.
            } else {
                // Partial batch. Estimate when the frame will fill from the
                // rate readings are arriving. If that's soon (high rates), a
                // short sleep is cheaper than being woken: a doorbell per
                // frame costs the producer a write() ~15k times a second at
                // 1M records/s. Otherwise sleep until the frame fills or the
                // flush deadline, whichever is first.
                const std::uint64_t due = batch_started_us + cfg_.flush_us;
                const std::uint64_t since = now - batch_started_us;
                const std::uint64_t fill_us =
                    since > 0 ? since * (batch_size - batch_n) / batch_n : 0;  // 0 = no estimate yet
                if (since < 50 || fill_us < 1000) {
                    std::this_thread::sleep_for(std::chrono::microseconds(50));
                } else {
                    idle_wait(popped, batch_size - batch_n, ack_socket(), due > now ? due - now : 0);
                }
                continue;
            }
        }

        if (!transport.connected()) {
            if (!pending && (!ack_mode || window_.empty())) continue;
            if (!transport.connect()) {
                if (transport.last_connect_failed_tls()) {
                    bump(tls_failures_);
                    std::lock_guard<std::mutex> lock(tls_error_mu_);
                    last_tls_error_ = transport.last_tls_error();
                }
                if (!sleep_unless_stopped(backoff.next_delay_ms())) break;
                continue;
            }
            if (transport.tls_enabled()) {
                const std::uint64_t us = transport.last_handshake_us();
                bump(tls_handshakes_);
                bump(tls_handshake_us_total_, us);
                if (us > tls_handshake_us_max_.load(std::memory_order_relaxed)) {
                    tls_handshake_us_max_.store(us, std::memory_order_relaxed);
                }
            }
            bump(connects_);
            if (ever_connected) bump(reconnects_);
            ever_connected = true;
            acked_since_connect = false;
            if (ack_mode) {
                ack_decoder_ = proto::StreamDecoder{};  // fresh stream, fresh decoder
                last_ack_progress_us = now_us();
                if (!resend_window(transport)) {
                    bump(send_errors_);
                    if (!sleep_unless_stopped(backoff.next_delay_ms())) break;
                    continue;
                }
            }
        }

        if (!pending) {
            // Window full: sleep until an ACK arrives (or the ACK timeout).
            const std::uint64_t now = now_us();
            const std::uint64_t due = last_ack_progress_us + ack_timeout_us;
            idle_wait(popped, 0, transport.fd(), due > now ? due - now : 0);
            continue;
        }

        if (ack_mode) {
            // The window owns the frame from here on: if this send fails it
            // goes out again after the reconnect.
            if (window_.empty()) last_ack_progress_us = now_us();
            auto& slot = window_.push(header.seq, frame.data(), frame_len, frame_records, pending_is_heartbeat);
            pending = false;
            if (send_frame(slot.bytes.data(), slot.len) == SendResult::Ok) {
                slot.sent_once = true;
                if (slot.heartbeat) {
                    bump(heartbeats_sent_);
                } else {
                    bump(frames_sent_);
                    bump(records_sent_, slot.records);
                }
                bump(bytes_sent_, slot.len);
                last_send_us = now_us();
                // No backoff.reset() here: in ACK mode only ACKs prove the link.
            } else {
                bump(send_errors_);
                if (!sleep_unless_stopped(backoff.next_delay_ms())) break;
            }
            continue;
        }

        if (send_frame(frame.data(), frame_len) == SendResult::Ok) {
            if (pending_is_heartbeat) {
                bump(heartbeats_sent_);
            } else {
                bump(frames_sent_);
                bump(records_sent_, frame_records);
            }
            // On the wire: with UDP authentication, the trailer too.
            bump(bytes_sent_, frame_len + (signer != nullptr ? udp_auth::kTrailerSize : 0));
            pending = false;
            last_send_us = now_us();
            backoff.reset();
        } else {
            bump(send_errors_);
            if (cfg_.proto == Proto::Udp) {
                pending = false;  // datagram lost; UDP mode does not retry
            } else if (!sleep_unless_stopped(backoff.next_delay_ms())) {
                break;            // TCP: keep the frame, reconnect, resend
            }
        }
    }
    // Half-close and drain instead of a plain close(), so the collector gets
    // every byte we sent (see Transport::close_gracefully).
    transport.close_gracefully(500);
    sender_done_.store(true, std::memory_order_release);
}

std::string Gateway::last_tls_error() const {
    std::lock_guard<std::mutex> lock(tls_error_mu_);
    return last_tls_error_;
}

GatewayStats Gateway::stats() const noexcept {
    constexpr auto r = std::memory_order_relaxed;
    GatewayStats s;
    s.produced = produced_.load(r);
    s.dropped_overflow = dropped_overflow_.load(r);
    s.frames_sent = frames_sent_.load(r);
    s.records_sent = records_sent_.load(r);
    s.bytes_sent = bytes_sent_.load(r);
    s.heartbeats_sent = heartbeats_sent_.load(r);
    s.send_errors = send_errors_.load(r);
    s.connects = connects_.load(r);
    s.reconnects = reconnects_.load(r);
    s.injected_drops = injected_drops_.load(r);
    s.injected_drop_records = injected_drop_records_.load(r);
    s.injected_corruptions = injected_corruptions_.load(r);
    s.injected_corrupt_records = injected_corrupt_records_.load(r);
    s.ring_high_water = ring_high_water_.load(r);
    s.acks_received = acks_received_.load(r);
    s.frames_retransmitted = frames_retransmitted_.load(r);
    s.ack_timeouts = ack_timeouts_.load(r);
    s.window_full_stalls = window_full_stalls_.load(r);
    s.nack_resends = nack_resends_.load(r);
    s.tls_handshakes = tls_handshakes_.load(r);
    s.tls_failures = tls_failures_.load(r);
    s.tls_handshake_us_total = tls_handshake_us_total_.load(r);
    s.tls_handshake_us_max = tls_handshake_us_max_.load(r);
    return s;
}

namespace {
// Reads a "Key:   123 kB" line from /proc/self/status. Returns 0 if absent.
std::uint64_t proc_status_kib(const char* key) noexcept {
    std::FILE* f = std::fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[256];
    std::uint64_t value = 0;
    const std::size_t key_len = std::strlen(key);
    while (std::fgets(line, sizeof line, f)) {
        if (std::strncmp(line, key, key_len) == 0 && line[key_len] == ':') {
            value = std::strtoull(line + key_len + 1, nullptr, 10);
            break;
        }
    }
    std::fclose(f);
    return value;
}
}  // namespace

std::uint64_t anon_rss_kib() noexcept { return proc_status_kib("RssAnon"); }

double cpu_seconds() noexcept {
    rusage ru{};
    if (::getrusage(RUSAGE_SELF, &ru) != 0) return 0.0;
    auto secs = [](const timeval& tv) { return static_cast<double>(tv.tv_sec) + static_cast<double>(tv.tv_usec) / 1e6; };
    return secs(ru.ru_utime) + secs(ru.ru_stime);
}

std::uint64_t max_rss_kib() noexcept {
    // Prefer VmHWM: on Linux, getrusage's ru_maxrss survives fork+exec, so a
    // process started from a big parent (e.g. a Python harness) would report
    // the parent's peak instead of its own.
    if (const std::uint64_t hwm = proc_status_kib("VmHWM")) return hwm;
    rusage ru{};
    if (::getrusage(RUSAGE_SELF, &ru) != 0) return 0;
#if defined(__APPLE__)
    return static_cast<std::uint64_t>(ru.ru_maxrss) / 1024;  // bytes on macOS
#else
    return static_cast<std::uint64_t>(ru.ru_maxrss);         // KiB on Linux
#endif
}

}  // namespace etg
