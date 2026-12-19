#include "etg/collector.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <memory>
#include <utility>

#include "etg/clock.hpp"
#include "etg/mqtt_bridge.hpp"

namespace etg {

namespace {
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

LatencySummary LatencyHistogram::summary() const {
    LatencySummary s;
    s.count = count_;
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
    if (cfg_.proto == Proto::Tcp && ::listen(sock_.get(), 16) != 0) return fail("listen");

    socklen_t len = sizeof addr;
    ::getsockname(sock_.get(), reinterpret_cast<sockaddr*>(&addr), &len);
    bound_port_ = ntohs(addr.sin_port);
    return true;
}

CollectorStats Collector::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    CollectorStats s = stats_;
    s.latency = latency_.summary();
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
    auto [it, inserted] = seq_.try_emplace(key);
    SeqState& st = it->second;
    const std::uint32_t seq = f.header.seq;

    if (inserted) {
        // Sessions start at seq 0. Frames before the first one we see went
        // to an earlier collector or were lost; either way they are not
        // coming here, so count them and do not ask for them.
        stats_.missing_frames += seq;
        st.expected = seq + 1;
        st.max_seen = seq;
    } else if (seq_before(seq, st.expected) || st.ahead.count(seq) != 0) {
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
        return key;
    }
    ++stats_.frames_ok;
    accepted_data = true;
    stats_.records += f.header.record_count;
    if (stats_.first_record_us == 0) stats_.first_record_us = now;
    stats_.last_record_us = now;
    for (std::size_t i = 0; i < f.header.record_count; ++i) {
        const std::uint64_t ts = f.records[i].timestamp_us;
        latency_.record(now >= ts ? now - ts : 0);
    }
    return key;
}

void Collector::send_control(int fd, std::uint32_t key, proto::FrameType type, std::uint32_t seq) {
    proto::FrameHeader h;
    h.type = type;
    h.device_id = static_cast<std::uint16_t>(key >> 16);
    h.session_id = static_cast<std::uint16_t>(key & 0xFFFF);
    h.seq = seq;
    std::array<std::uint8_t, proto::frame_size_for(0)> buf{};
    const std::size_t n = proto::encode_frame(h, nullptr, 0, buf.data(), buf.size());
    // Never block the collector on a slow gateway. A lost ACK is superseded
    // by the next one; a lost NACK is covered by the gateway's ACK timeout.
    if (::send(fd, buf.data(), n, MSG_DONTWAIT | kNoSignal) == static_cast<ssize_t>(n)) {
        std::lock_guard<std::mutex> lock(mu_);
        if (type == proto::FrameType::Ack) {
            ++stats_.acks_sent;
        } else {
            ++stats_.nacks_sent;
        }
    }
}

void Collector::run_tcp(const std::atomic<bool>& stop, std::uint64_t expect, std::uint64_t deadline_us) {
    struct Client {
        Socket sock;
        std::unique_ptr<proto::StreamDecoder> decoder;
        std::uint64_t crc_seen = 0, hdr_seen = 0, skip_seen = 0;
    };
    std::vector<Client> clients;
    std::vector<pollfd> pfds;
    std::array<std::uint8_t, 64 * 1024> buf{};
    auto frame = std::make_unique<proto::DecodedFrame>();
    std::vector<std::uint32_t> nacks;

    while (!done(stop, expect, deadline_us)) {
        pfds.clear();
        pfds.push_back({sock_.get(), POLLIN, 0});
        for (const auto& c : clients) pfds.push_back({c.sock.get(), POLLIN, 0});

        const int rc = ::poll(pfds.data(), pfds.size(), 50);
        if (rc <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            Socket s(::accept(sock_.get(), nullptr, nullptr));
            if (s.valid()) {
                set_nosigpipe(s.get());
                clients.push_back({std::move(s), std::make_unique<proto::StreamDecoder>()});
                std::lock_guard<std::mutex> lock(mu_);
                ++stats_.connections;
            }
        }

        // pfds[i + 1] corresponds to clients[i] as they were before accept.
        for (std::size_t i = 0; i + 1 < pfds.size(); ++i) {
            if (!(pfds[i + 1].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            Client& c = clients[i];
            const ssize_t n = ::recv(c.sock.get(), buf.data(), buf.size(), 0);
            if (n <= 0) {
                if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
                c.sock.reset();  // peer closed or error; removed below
                continue;
            }
            {
                std::lock_guard<std::mutex> lock(mu_);
                stats_.bytes_received += static_cast<std::uint64_t>(n);
            }
            std::size_t off = 0;
            bool got_frame = false;
            std::uint32_t key = 0;
            nacks.clear();
            while (off < static_cast<std::size_t>(n)) {
                off += c.decoder->feed(buf.data() + off, static_cast<std::size_t>(n) - off);
                while (c.decoder->next(*frame) == proto::DecodeStatus::Ok) {
                    key = on_frame(*frame, now_us(), true, &nacks);
                    got_frame = true;
                }
            }
            // Ask for each newly missing frame, then one cumulative ACK per
            // read (not per frame).
            for (const std::uint32_t m : nacks) send_control(c.sock.get(), key, proto::FrameType::Nack, m);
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
                if (known) send_control(c.sock.get(), key, proto::FrameType::Ack, next);
            }
            std::lock_guard<std::mutex> lock(mu_);
            stats_.crc_errors += c.decoder->crc_errors() - c.crc_seen;
            stats_.header_errors += c.decoder->header_errors() - c.hdr_seen;
            stats_.bytes_skipped += c.decoder->bytes_skipped() - c.skip_seen;
            c.crc_seen = c.decoder->crc_errors();
            c.hdr_seen = c.decoder->header_errors();
            c.skip_seen = c.decoder->bytes_skipped();
        }

        for (std::size_t i = 0; i < clients.size();) {
            if (!clients[i].sock.valid()) {
                clients.erase(clients.begin() + static_cast<std::ptrdiff_t>(i));
            } else {
                ++i;
            }
        }
    }
}

void Collector::run_udp(const std::atomic<bool>& stop, std::uint64_t expect, std::uint64_t deadline_us) {
    std::array<std::uint8_t, 64 * 1024> buf{};
    auto frame = std::make_unique<proto::DecodedFrame>();

    while (!done(stop, expect, deadline_us)) {
        pollfd pfd{sock_.get(), POLLIN, 0};
        if (::poll(&pfd, 1, 50) <= 0) continue;

        // Drain everything queued before polling again.
        for (int i = 0; i < 1024; ++i) {
            const ssize_t n = ::recv(sock_.get(), buf.data(), buf.size(), MSG_DONTWAIT);
            if (n <= 0) break;
            const auto len = static_cast<std::size_t>(n);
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
