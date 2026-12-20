#include "etg/collector.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <deque>
#include <memory>
#include <utility>

#include "etg/clock.hpp"
#include "etg/mqtt_bridge.hpp"

namespace etg {

namespace {
// listen() backlog; the kernel lowers it to its own limit.
constexpr int kListenBacklog = 4096;
#if defined(MSG_NOSIGNAL)
constexpr int kNoSignal = MSG_NOSIGNAL;
#else
constexpr int kNoSignal = 0;
#endif

// A gateway that disconnects must not kill the collector with SIGPIPE.
void set_nosigpipe(int fd) {
#if defined(SO_NOSIGPIPE)
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#else
    (void)fd;
#endif
}
}  // namespace

void LatencyHistogram::record(std::uint64_t us) noexcept {
    ++count_;
    sum_ += us;
    if (us > max_) max_ = us;
    if (us >= kRangeUs) {
        ++over_;
        return;
    }
    ++buckets_[us];
}

std::vector<std::uint64_t> LatencyHistogram::cumulative(const std::vector<std::uint64_t>& upper_bounds_us) const {
    std::vector<std::uint64_t> out;
    out.reserve(upper_bounds_us.size());
    std::uint64_t seen = 0, us = 0;
    for (const std::uint64_t bound : upper_bounds_us) {
        for (; us <= bound && us < kRangeUs; ++us) seen += buckets_[us];
        out.push_back(seen);
    }
    return out;
}

LatencySummary LatencyHistogram::summary() const {
    LatencySummary s;
    s.count = count_;
    s.sum_us = sum_;
    s.max_us = max_;
    s.over_range = over_;
    if (count_ == 0) return s;
    s.mean_us = static_cast<double>(sum_) / static_cast<double>(count_);

    auto percentile = [&](double q) -> std::uint64_t {
        const auto target = static_cast<std::uint64_t>(q * static_cast<double>(count_ - 1)) + 1;
        std::uint64_t seen = 0;
        for (std::uint64_t us = 0; us < kRangeUs; ++us) {
            seen += buckets_[us];
            if (seen >= target) return us;
        }
        return kRangeUs;  // in the overflow region
    };
    s.p50_us = percentile(0.50);
    s.p90_us = percentile(0.90);
    s.p99_us = percentile(0.99);
    s.p999_us = percentile(0.999);
    return s;
}

Collector::Collector(CollectorConfig cfg) : cfg_(std::move(cfg)) {}

bool Collector::open(std::string* err) {
    auto fail = [&](const char* what) {
        if (err) *err = std::string(what) + ": " + std::strerror(errno);
        sock_.reset();
        return false;
    };

    if (cfg_.max_sessions == 0) {
        if (err) *err = "max_sessions must be at least 1";
        return false;
    }
    // An evicted session's old datagrams must already be outside the replay
    // window, or forgetting it could let a recording back in.
    if (cfg_.proto == Proto::Udp && !cfg_.udp_keys.empty() && cfg_.session_idle_timeout_ms != 0 &&
        cfg_.session_idle_timeout_ms <= cfg_.udp_max_age_ms + cfg_.udp_max_skew_ms) {
        if (err) {
            *err = "session idle timeout (" + std::to_string(cfg_.session_idle_timeout_ms) +
                   " ms) must exceed the UDP replay window (max age + max skew = " +
                   std::to_string(cfg_.udp_max_age_ms + cfg_.udp_max_skew_ms) + " ms)";
        }
        return false;
    }

    sock_.reset(::socket(AF_INET, cfg_.proto == Proto::Tcp ? SOCK_STREAM : SOCK_DGRAM, 0));
    if (!sock_.valid()) return fail("socket");

    int one = 1;
    ::setsockopt(sock_.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (cfg_.proto == Proto::Udp) {
        // Bursty senders can outrun the default receive buffer. Ask for 8 MiB
        // and halve until the OS accepts: macOS rejects requests near its
        // kern.ipc.maxsockbuf limit outright instead of clamping like Linux.
        for (int rcvbuf = 8 * 1024 * 1024; rcvbuf >= 256 * 1024; rcvbuf /= 2) {
            if (::setsockopt(sock_.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf) == 0) break;
        }
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg_.port);
    if (::inet_pton(AF_INET, cfg_.bind.c_str(), &addr.sin_addr) != 1) {
        errno = EINVAL;
        return fail("bind address");
    }
    if (::bind(sock_.get(), reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) return fail("bind");
    if (cfg_.proto == Proto::Tcp) {
        // A fleet reconnects all at once after an outage. With a short
        // backlog the kernel drops the SYNs that don't fit and those devices
        // retry after 1, 2, 4, 8... seconds: measured with bench/run_scale.py,
        // a backlog of 16 stretched 1000 TLS devices' reconnect past a minute.
        // The kernel caps this at its own limit (net.core.somaxconn on Linux,
        // kern.ipc.somaxconn on macOS).
        if (::listen(sock_.get(), kListenBacklog) != 0) return fail("listen");
        // Non-blocking, so the loop can accept everything that is waiting.
        ::fcntl(sock_.get(), F_SETFL, ::fcntl(sock_.get(), F_GETFL, 0) | O_NONBLOCK);
        std::string perr;
        poller_ = Poller::create(cfg_.event_loop, &perr);
        if (!poller_) {
            if (err) *err = perr;
            sock_.reset();
            return false;
        }
        if (!poller_->add(sock_.get(), ~std::uint64_t{0}, false)) return fail("event loop");
    }

    socklen_t len = sizeof addr;
    ::getsockname(sock_.get(), reinterpret_cast<sockaddr*>(&addr), &len);
    bound_port_ = ntohs(addr.sin_port);
    return true;
}

std::map<std::uint16_t, DeviceStats> Collector::devices() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::map<std::uint16_t, DeviceStats> d = devices_;
    // Gaps still open, counted the same way as in stats(), so the devices'
    // missing_frames always add up to the total.
    for (const auto& [key, st] : seq_) {
        if (!proto::seq_before(st.max_seen, st.expected)) {
            d[static_cast<std::uint16_t>(key >> 16)].missing_frames +=
                (st.max_seen - st.expected + 1) - st.ahead.size();
        }
    }
    return d;
}

std::vector<std::uint64_t> Collector::latency_buckets() const {
    std::lock_guard<std::mutex> lock(mu_);
    return latency_.cumulative(latency_bucket_bounds_us());
}

CollectorStats Collector::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    CollectorStats s = stats_;
    s.latency = latency_.summary();
    s.sessions_active = seq_.size();
    // Gaps still open (TCP): seqs between the cumulative ACK and the highest
    // frame seen that have not arrived (yet).
    for (const auto& [key, st] : seq_) {
        if (!proto::seq_before(st.max_seen, st.expected)) {
            s.missing_frames += (st.max_seen - st.expected + 1) - st.ahead.size();
        }
    }
    return s;
}

bool Collector::done(const std::atomic<bool>& stop, std::uint64_t expect, std::uint64_t deadline_us) const {
    if (stop.load(std::memory_order_acquire)) return true;
    if (deadline_us != 0 && now_us() >= deadline_us) return true;
    if (expect != 0) {
        std::lock_guard<std::mutex> lock(mu_);
        if (stats_.records >= expect) return true;
    }
    return false;
}

void Collector::evict_idle(std::uint64_t now) {
    if (cfg_.session_idle_timeout_ms == 0 || now < next_sweep_us_) return;
    const std::uint64_t timeout_us = cfg_.session_idle_timeout_ms * 1000;
    // A quarter of the timeout, at most a second: a session is freed at most
    // a quarter late, and a sweep (one pass over the sessions) is rare.
    next_sweep_us_ = now + std::min<std::uint64_t>(timeout_us / 4, 1'000'000);
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = seq_.begin(); it != seq_.end();) {
        SeqState& st = it->second;
        if (now - st.last_us <= timeout_us) {
            ++it;
            continue;
        }
        // Gaps still open are final now: count them as stats() would have,
        // so totals and per-device numbers stay the same across eviction.
        const std::uint32_t key = it->first;
        if (!proto::seq_before(st.max_seen, st.expected)) {
            const std::uint64_t open = (st.max_seen - st.expected + 1) - st.ahead.size();
            stats_.missing_frames += open;
            devices_[static_cast<std::uint16_t>(key >> 16)].missing_frames += open;
            st.expected = st.max_seen + 1;
        }
        Retired& r = retired_[key];
        r.expected = st.expected;
        r.stamp = ++retired_stamp_;
        retired_order_.emplace_back(key, r.stamp);
        it = seq_.erase(it);
        ++stats_.sessions_evicted;
    }
    // Bound the memory of evicted sessions too: forget the oldest. An entry
    // whose session came back (or was evicted again since) is skipped.
    while (retired_.size() > cfg_.max_retired_sessions && !retired_order_.empty()) {
        const auto [key, stamp] = retired_order_.front();
        retired_order_.pop_front();
        const auto r = retired_.find(key);
        if (r != retired_.end() && r->second.stamp == stamp) {
            retired_.erase(r);
            ++stats_.sessions_forgotten;
        }
    }
    // Stale order entries (resumed sessions) must not pile up either.
    while (!retired_order_.empty() && retired_order_.size() > 2 * retired_.size() + 64) {
        const auto [key, stamp] = retired_order_.front();
        const auto r = retired_.find(key);
        if (r != retired_.end() && r->second.stamp == stamp) break;
        retired_order_.pop_front();
    }
}

void Collector::run(const std::atomic<bool>& stop, std::uint64_t expect_records,
                    std::uint64_t max_duration_ms) {
    const std::uint64_t deadline = max_duration_ms ? now_us() + max_duration_ms * 1000 : 0;
    if (cfg_.proto == Proto::Tcp) {
        run_tcp(stop, expect_records, deadline);
    } else {
        run_udp(stop, expect_records, deadline);
    }
}

std::uint32_t Collector::on_frame(const proto::DecodedFrame& f, std::uint64_t now, bool hold_gaps,
                                  std::vector<std::uint32_t>* nacks) {
    bool accepted_data = false;
    const std::uint32_t key = record_frame(f, now, hold_gaps, nacks, accepted_data);
    // Outside the collector's lock: formatting and queueing for MQTT must
    // not hold up stats() or the next frame.
    if (accepted_data && bridge_ != nullptr) bridge_->offer(f);
    return key;
}

std::uint32_t Collector::record_frame(const proto::DecodedFrame& f, std::uint64_t now, bool hold_gaps,
                                      std::vector<std::uint32_t>* nacks, bool& accepted_data) {
    using proto::seq_before;
    std::lock_guard<std::mutex> lock(mu_);
    const std::uint32_t key = (static_cast<std::uint32_t>(f.header.device_id) << 16) | f.header.session_id;
    // Per-device numbers: whatever this frame adds to the totals is added to
    // its device too, at every exit below.
    DeviceStats& dev = devices_[f.header.device_id];
    struct Attribute {
        DeviceStats& dev;
        CollectorStats& totals;
        std::uint64_t missing0, dup0;
        ~Attribute() {
            dev.missing_frames += totals.missing_frames - missing0;
            dev.duplicate_frames += totals.duplicate_frames - dup0;
        }
    } attribute{dev, stats_, stats_.missing_frames, stats_.duplicate_frames};
    dev.last_seen_us = now;
    auto found = seq_.find(key);
    if (found == seq_.end() && seq_.size() >= cfg_.max_sessions) {
        ++stats_.sessions_refused;  // no state for it, and no room for more
        return key;
    }
    auto [it, inserted] = found != seq_.end() ? std::make_pair(found, false) : seq_.try_emplace(key);
    SeqState& st = it->second;
    st.last_us = now;
    const std::uint32_t seq = f.header.seq;

    if (inserted) {
        const auto r = retired_.find(key);
        if (r != retired_.end()) {
            // Evicted earlier and back again: continue where it stopped, as
            // if it had never been evicted (nothing open, nothing missing).
            st.expected = r->second.expected;
            st.max_seen = st.expected - 1;
            retired_.erase(r);
            ++stats_.sessions_resumed;
            inserted = false;
        }
    }

    if (inserted) {
        // Sessions start at seq 0. Frames before the first one we see went
        // to an earlier collector or were lost; either way they are not
        // coming here, so count them and do not ask for them.
        stats_.missing_frames += seq;
        st.expected = seq + 1;
        st.max_seen = seq;
    } else if (seq_before(seq, st.expected) || st.ahead.count(seq) != 0) {
        // (A resumed session lands here for frames it sent before eviction.)
        // Already have it: a resend after reconnect or NACK, or UDP reorder.
        ++stats_.duplicate_frames;
        return key;
    } else if (!hold_gaps) {
        // UDP: nothing will be resent, so a gap is final.
        stats_.missing_frames += seq - st.expected;
        st.expected = seq + 1;
        if (seq_before(st.max_seen, seq)) st.max_seen = seq;
    } else {
        // TCP: keep the cumulative ACK at the first gap until it is filled.
        if (seq != st.expected) {
            if (seq_before(seq, st.max_seen)) ++stats_.gaps_filled;  // a NACKed frame arrived
            st.ahead.insert(seq);
        } else {
            if (!st.ahead.empty()) ++stats_.gaps_filled;
            ++st.expected;
            while (st.ahead.erase(st.expected) != 0) ++st.expected;
        }
        if (seq_before(st.max_seen, seq)) {
            // New gap(s) between the previous highest frame and this one.
            if (nacks != nullptr) {
                std::uint32_t asked = 0;
                for (std::uint32_t m = st.max_seen + 1; m != seq && asked < 64; ++m, ++asked) nacks->push_back(m);
            }
            st.max_seen = seq;
        }
        // Bound memory: give up on the oldest gap if too much piles up past it.
        while (st.ahead.size() > cfg_.max_ahead) {
            ++stats_.missing_frames;
            ++st.expected;
            while (st.ahead.erase(st.expected) != 0) ++st.expected;
        }
    }

    if (f.header.type == proto::FrameType::Heartbeat) {
        ++stats_.heartbeats;
        ++dev.heartbeats;
        return key;
    }
    ++stats_.frames_ok;
    ++dev.frames;
    accepted_data = true;
    stats_.records += f.header.record_count;
    dev.records += f.header.record_count;
    if (stats_.first_record_us == 0) stats_.first_record_us = now;
    stats_.last_record_us = now;
    for (std::size_t i = 0; i < f.header.record_count; ++i) {
        const proto::Reading& r = f.records[i];
        latency_.record(now >= r.timestamp_us ? now - r.timestamp_us : 0);
        if (r.sensor_id < kMaxTrackedSensors) {
            // Grows only when a new sensor id first appears.
            if (r.sensor_id >= dev.sensors.size()) dev.sensors.resize(r.sensor_id + 1u);
            SensorLatest& s = dev.sensors[r.sensor_id];
            s.seen = true;
            s.kind = r.kind;
            s.value = r.value;
        }
    }
    return key;
}

// One TCP connection. With TLS, the handshake runs non-blocking inside the
// poll loop, and `device_id` is set from the client's certificate.
struct Collector::Client {
    Socket sock;
    tls::Session tls;              // valid only on a TLS connection
    bool handshaking = false;
    bool want_write = false;       // TLS asked to be called again when writable
    bool more_to_read = false;     // TLS: stopped reading before WantRead
    bool write_registered = false; // the poller is watching for writability
    bool pending_listed = false;   // on the list of clients with data left over
    std::uint64_t accepted_us = 0;
    int device_id = -1;            // from the certificate; -1 = plaintext, any device
    std::vector<std::uint8_t> out; // TLS: control frames not yet written
    std::unique_ptr<proto::StreamDecoder> decoder;
    std::uint64_t crc_seen = 0, hdr_seen = 0, skip_seen = 0;
};

namespace {
// Most control bytes queued per TLS client. ACKs are cumulative, so when a
// gateway stops reading, dropping new ones loses nothing that the next ACK
// won't carry; this only bounds memory.
constexpr std::size_t kMaxQueuedControlBytes = 64 * 1024;
// Most bytes read from one TLS client per poll round, so one fast client
// can't starve the rest.
constexpr std::size_t kMaxTlsReadPerRound = 1024 * 1024;
// Most connections accepted per poll round: enough to drain a reconnect
// burst quickly, small enough that connected devices still get served
// between batches of new ones.
constexpr int kMaxAcceptsPerRound = 256;
}  // namespace

void Collector::flush_tls(Client& c) {
    c.want_write = false;
    std::size_t off = 0;
    while (off < c.out.size()) {
        std::size_t n = 0;
        const tls::Io io = c.tls.write(c.out.data() + off, c.out.size() - off, n);
        off += n;
        if (io == tls::Io::Ok) continue;
        if (io == tls::Io::WantWrite) c.want_write = true;
        if (io == tls::Io::Closed || io == tls::Io::Error) c.sock.reset();
        break;
    }
    c.out.erase(c.out.begin(), c.out.begin() + static_cast<std::ptrdiff_t>(off));
}

void Collector::send_control(Client& c, std::uint32_t key, proto::FrameType type, std::uint32_t seq) {
    proto::FrameHeader h;
    h.type = type;
    h.device_id = static_cast<std::uint16_t>(key >> 16);
    h.session_id = static_cast<std::uint16_t>(key & 0xFFFF);
    h.seq = seq;
    std::array<std::uint8_t, proto::frame_size_for(0)> buf{};
    const std::size_t n = proto::encode_frame(h, nullptr, 0, buf.data(), buf.size());
    bool sent = false;
    if (c.tls.valid()) {
        // A TLS write that can't finish must be retried with the same bytes,
        // so control frames go through a queue instead of being dropped
        // half-written. A full queue drops whole frames only.
        if (c.out.size() + n <= kMaxQueuedControlBytes) {
            c.out.insert(c.out.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
            sent = true;
            flush_tls(c);
        }
    } else {
        // Never block the collector on a slow gateway. A lost ACK is superseded
        // by the next one; a lost NACK is covered by the gateway's ACK timeout.
        sent = ::send(c.sock.get(), buf.data(), n, MSG_DONTWAIT | kNoSignal) == static_cast<ssize_t>(n);
    }
    if (sent) {
        std::lock_guard<std::mutex> lock(mu_);
        if (type == proto::FrameType::Ack) {
            ++stats_.acks_sent;
        } else {
            ++stats_.nacks_sent;
        }
    }
}

void Collector::reject_tls(Client& c, std::string why, bool timeout) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        ++stats_.tls_handshake_failures;
        if (timeout) ++stats_.tls_handshake_timeouts;
        stats_.last_tls_error = std::move(why);
    }
    c.tls.reset();
    c.sock.reset();
}

bool Collector::process_bytes(Client& c, const std::uint8_t* data, std::size_t n) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        stats_.bytes_received += n;
    }
    thread_local std::unique_ptr<proto::DecodedFrame> frame = std::make_unique<proto::DecodedFrame>();
    thread_local std::vector<std::uint32_t> nacks;
    std::size_t off = 0;
    bool got_frame = false;
    bool ok = true;
    std::uint32_t key = 0;
    nacks.clear();
    while (ok && off < n) {
        off += c.decoder->feed(data + off, n - off);
        while (c.decoder->next(*frame) == proto::DecodeStatus::Ok) {
            // A device authenticated by its certificate may only send its
            // own data. Anything else means a misconfigured or compromised
            // device: stop listening to this connection altogether.
            if (c.device_id >= 0 && frame->header.device_id != c.device_id) {
                std::lock_guard<std::mutex> lock(mu_);
                ++stats_.identity_violations;
                stats_.last_tls_error = "frame for device " + std::to_string(frame->header.device_id) +
                                        " on a connection authenticated as device " +
                                        std::to_string(c.device_id);
                ok = false;
                break;
            }
            key = on_frame(*frame, now_us(), true, &nacks);
            got_frame = true;
        }
    }
    if (ok) {
        // Ask for each newly missing frame, then one cumulative ACK per read
        // (not per frame).
        for (const std::uint32_t m : nacks) send_control(c, key, proto::FrameType::Nack, m);
        if (got_frame) {
            std::uint32_t next = 0;
            bool known = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                const auto st = seq_.find(key);
                if (st != seq_.end()) {
                    next = st->second.expected;
                    known = true;
                }
            }
            if (known) send_control(c, key, proto::FrameType::Ack, next);
        }
    }
    std::lock_guard<std::mutex> lock(mu_);
    stats_.crc_errors += c.decoder->crc_errors() - c.crc_seen;
    stats_.header_errors += c.decoder->header_errors() - c.hdr_seen;
    stats_.bytes_skipped += c.decoder->bytes_skipped() - c.skip_seen;
    c.crc_seen = c.decoder->crc_errors();
    c.hdr_seen = c.decoder->header_errors();
    c.skip_seen = c.decoder->bytes_skipped();
    return ok;
}

void Collector::run_tcp(const std::atomic<bool>& stop, std::uint64_t expect, std::uint64_t deadline_us) {
    // Clients live in slots. A slot's token (generation << 32 | index)
    // identifies it in poller events, in the list of TLS clients with data
    // left over, and in the handshake queue. Freeing a slot bumps its
    // generation, so anything still holding the old token finds nothing,
    // even if the slot has been reused by then.
    struct Slot {
        std::unique_ptr<Client> client;
        std::uint32_t gen = 0;
    };
    std::vector<Slot> slots;
    std::vector<std::uint32_t> free_slots;
    constexpr std::uint64_t kListenerToken = ~std::uint64_t{0};
    auto token_of = [&](std::uint32_t idx) { return (std::uint64_t{slots[idx].gen} << 32) | idx; };
    auto lookup = [&](std::uint64_t token, std::uint32_t& idx) -> Client* {
        idx = static_cast<std::uint32_t>(token & 0xFFFFFFFFu);
        if (idx >= slots.size() || slots[idx].gen != static_cast<std::uint32_t>(token >> 32)) return nullptr;
        return slots[idx].client.get();
    };

    Poller& poller = *poller_;
    std::vector<Poller::Event> events;
    std::vector<std::uint64_t> pending, pending_now;  // TLS clients with decrypted data left over
    // Handshakes in accept order. The timeout is the same for everyone, so
    // the oldest is at the front and expiry checks touch only expired ones.
    std::deque<std::pair<std::uint64_t, std::uint64_t>> handshakes;  // (accepted_us, token)
    std::array<std::uint8_t, 64 * 1024> buf{};
    const bool use_tls = cfg_.tls != nullptr;
    const std::uint64_t handshake_timeout_us = static_cast<std::uint64_t>(cfg_.tls_handshake_timeout_ms) * 1000;

    // Everything one client does when it is ready (or has data left over).
    // Returns false if the client is gone.
    auto service = [&](Client& c, bool readable, bool writable) {
        if (c.handshaking) {
            if (!readable && !writable) return true;
            const tls::Io io = c.tls.handshake();
            if (io == tls::Io::WantRead || io == tls::Io::WantWrite) {
                c.want_write = io == tls::Io::WantWrite;
                return true;
            }
            if (io != tls::Io::Ok) {
                reject_tls(c, io == tls::Io::Closed ? "TLS handshake failed: connection closed by peer" : c.tls.error(),
                           false);
                return false;
            }
            c.handshaking = false;
            c.want_write = false;
            c.device_id = c.tls.peer_device_id();
            if (c.device_id < 0) {
                reject_tls(c, std::string("client certificate CN is not ") + tls::kDeviceCnPrefix + "<id>", false);
                return false;
            }
            {
                std::lock_guard<std::mutex> lock(mu_);
                ++stats_.tls_handshakes;
            }
            c.more_to_read = true;  // data may have followed the handshake
        }

        if (!c.tls.valid()) {
            // Plaintext: one recv per readiness. Level-triggered, so anything
            // left in the socket is reported again on the next wait.
            if (!readable) return true;
            const ssize_t n = ::recv(c.sock.get(), buf.data(), buf.size(), 0);
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return true;
            if (n <= 0) return false;  // peer closed, or an error
            return process_bytes(c, buf.data(), static_cast<std::size_t>(n));
        }

        // TLS: decrypted bytes can sit inside OpenSSL where the poller can't
        // see them, so read until it says WantRead (or the per-round cap).
        if (writable) flush_tls(c);
        if (!c.sock.valid()) return false;
        if (!readable && !c.more_to_read) return true;
        c.more_to_read = false;
        std::size_t this_round = 0;
        while (c.sock.valid()) {
            if (this_round >= kMaxTlsReadPerRound) {
                c.more_to_read = true;
                break;
            }
            std::size_t got = 0;
            const tls::Io io = c.tls.read(buf.data(), buf.size(), got);
            if (io == tls::Io::Ok) {
                this_round += got;
                if (!process_bytes(c, buf.data(), got)) return false;
                continue;
            }
            if (io == tls::Io::WantWrite) c.want_write = true;
            if (io == tls::Io::Closed || io == tls::Io::Error) {
                c.tls.shutdown();  // answer close_notify; then close
                return false;
            }
            break;
        }
        if (c.sock.valid() && !c.out.empty()) flush_tls(c);
        return c.sock.valid();
    };

    // Stops watching a client and frees its slot. fd is taken before
    // anything closes the socket: it must leave the poller before the number
    // can be reused by an accept.
    auto release = [&](std::uint32_t idx, int fd) {
        poller.remove(fd);
        slots[idx].client->tls.reset();
        slots[idx].client.reset();  // closes the socket, if still open
        ++slots[idx].gen;
        free_slots.push_back(idx);
    };

    // Runs service() and then keeps the poller and the lists in step with
    // the client: write interest, data left over, or removal.
    auto handle = [&](std::uint32_t idx, bool readable, bool writable) {
        Client& c = *slots[idx].client;
        const int fd = c.sock.get();
        if (!service(c, readable, writable) || !c.sock.valid()) {
            release(idx, fd);
            return;
        }
        if (c.want_write != c.write_registered) {
            poller.set_write(fd, token_of(idx), c.want_write);
            c.write_registered = c.want_write;
        }
        if (c.more_to_read && !c.pending_listed) {
            c.pending_listed = true;
            pending.push_back(token_of(idx));
        }
    };

    while (!done(stop, expect, deadline_us)) {
        evict_idle(now_us());
        if (poller.wait(events, pending.empty() ? 50 : 0) < 0) continue;

        bool listener_ready = false;
        for (const Poller::Event& e : events) {
            if (e.token == kListenerToken) {
                listener_ready = true;
                continue;
            }
            std::uint32_t idx = 0;
            if (lookup(e.token, idx) != nullptr) handle(idx, e.readable, e.writable);
        }

        // TLS clients that stopped at the per-round cap, or have decrypted
        // data waiting inside OpenSSL, get another turn without an event.
        pending_now.swap(pending);
        pending.clear();
        for (const std::uint64_t t : pending_now) {
            std::uint32_t idx = 0;
            Client* c = lookup(t, idx);
            if (c == nullptr) continue;
            c->pending_listed = false;
            if (c->more_to_read) handle(idx, false, false);
        }

        // Handshake timeouts: only the expired front of the queue is touched.
        const std::uint64_t now = now_us();
        while (!handshakes.empty() && now - handshakes.front().first > handshake_timeout_us) {
            std::uint32_t idx = 0;
            Client* c = lookup(handshakes.front().second, idx);
            handshakes.pop_front();
            if (c == nullptr || !c->handshaking) continue;
            const int fd = c->sock.get();
            reject_tls(*c, "TLS handshake timed out", true);
            release(idx, fd);
        }

        // Accept everything waiting (up to a cap), not one per round: a
        // reconnecting fleet shouldn't take one round per device.
        for (int a = 0; listener_ready && a < kMaxAcceptsPerRound; ++a) {
            Socket s(::accept(sock_.get(), nullptr, nullptr));
            if (!s.valid()) break;  // EAGAIN: nothing left (or an error; retried next round)
            set_nosigpipe(s.get());
            // Non-blocking for both TLS and plaintext: a reported socket may
            // have nothing to read by the time it's read.
            ::fcntl(s.get(), F_SETFL, ::fcntl(s.get(), F_GETFL, 0) | O_NONBLOCK);
            auto c = std::make_unique<Client>();
            c->decoder = std::make_unique<proto::StreamDecoder>();
            if (use_tls) {
                std::string err;
                c->tls = tls::Session::server(*cfg_.tls, s.get(), &err);
                c->handshaking = true;
                c->accepted_us = now_us();
                if (!c->tls.valid()) {
                    reject_tls(*c, err, false);
                    continue;
                }
            }
            std::uint32_t idx = 0;
            if (!free_slots.empty()) {
                idx = free_slots.back();
                free_slots.pop_back();
            } else {
                idx = static_cast<std::uint32_t>(slots.size());
                slots.emplace_back();
            }
            if (!poller.add(s.get(), token_of(idx), false)) {
                free_slots.push_back(idx);
                continue;  // closes s
            }
            c->sock = std::move(s);
            slots[idx].client = std::move(c);
            {
                std::lock_guard<std::mutex> lock(mu_);
                ++stats_.connections;
            }
            if (use_tls) {
                handshakes.emplace_back(slots[idx].client->accepted_us, token_of(idx));
                handle(idx, true, false);  // the ClientHello may already be here
            }
        }
    }

    for (const Slot& s : slots) {
        if (s.client && s.client->sock.valid()) poller.remove(s.client->sock.get());
    }
}

void Collector::run_udp(const std::atomic<bool>& stop, std::uint64_t expect, std::uint64_t deadline_us) {
    std::array<std::uint8_t, 64 * 1024> buf{};
    auto frame = std::make_unique<proto::DecodedFrame>();
    std::unique_ptr<udp_auth::Verifier> verifier;
    if (!cfg_.udp_keys.empty()) {
        udp_auth::VerifierConfig vc;
        vc.max_age_ms = cfg_.udp_max_age_ms;
        vc.max_skew_ms = cfg_.udp_max_skew_ms;
        // Frames from before this collector started can only be replays:
        // the sequence state that would have caught them is gone.
        vc.not_before_ms = udp_auth::wall_clock_ms();
        verifier = std::make_unique<udp_auth::Verifier>(cfg_.udp_keys, vc);
    }

    while (!done(stop, expect, deadline_us)) {
        evict_idle(now_us());
        pollfd pfd{sock_.get(), POLLIN, 0};
        if (::poll(&pfd, 1, 50) <= 0) continue;

        // Drain everything queued before polling again.
        for (int i = 0; i < 1024; ++i) {
            const ssize_t n = ::recv(sock_.get(), buf.data(), buf.size(), MSG_DONTWAIT);
            if (n <= 0) break;
            auto len = static_cast<std::size_t>(n);
            if (verifier != nullptr) {
                // Authenticate first: nothing in an unauthenticated datagram
                // reaches the decoder or the sequence tracking.
                std::size_t frame_len = 0;
                const udp_auth::Verdict v = verifier->verify(buf.data(), len, udp_auth::wall_clock_ms(), frame_len);
                if (v != udp_auth::Verdict::Ok) {
                    std::lock_guard<std::mutex> lock(mu_);
                    stats_.bytes_received += len;
                    switch (v) {
                        case udp_auth::Verdict::UnknownDevice: ++stats_.udp_unknown_device; break;
                        case udp_auth::Verdict::Stale:
                        case udp_auth::Verdict::Future: ++stats_.udp_stale; break;
                        case udp_auth::Verdict::Malformed: ++stats_.header_errors; break;
                        default: ++stats_.udp_auth_failures; break;
                    }
                    continue;
                }
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    stats_.bytes_received += len - frame_len;  // the trailer; the frame is counted below
                }
                len = frame_len;
            }
            const proto::DecodeStatus st = proto::decode_frame(buf.data(), len, *frame);
            {
                std::lock_guard<std::mutex> lock(mu_);
                stats_.bytes_received += len;
                if (st == proto::DecodeStatus::BadCrc) {
                    ++stats_.crc_errors;
                } else if (st != proto::DecodeStatus::Ok || frame->frame_size != len) {
                    ++stats_.header_errors;  // truncated, oversized or malformed datagram
                }
            }
            if (st == proto::DecodeStatus::Ok && frame->frame_size == len) on_frame(*frame, now_us(), false, nullptr);
        }
    }
}

}  // namespace etg
