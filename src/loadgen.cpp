#include "etg/loadgen.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <memory>
#include <thread>
#include <vector>

#include "etg/clock.hpp"
#include "etg/protocol.hpp"
#include "etg/sensor.hpp"
#include "etg/tls.hpp"

namespace etg {

namespace {

#if defined(MSG_NOSIGNAL)
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif

void set_nonblocking(int fd) { ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK); }

}  // namespace

struct LoadGen::Device {
    std::uint16_t id = 0;
    std::uint16_t session = 0;
    std::uint32_t seq = 0;
    int fd = -1;
    std::shared_ptr<const tls::Context> ctx;  // one per device: each has its own certificate
    tls::Session tls;
    enum class State { Connecting, Handshaking, Ready, Failed } state = State::Connecting;
    std::unique_ptr<SensorBank> sensors;
    std::vector<std::uint8_t> out;  // encoded frames not yet written
    std::uint64_t next_due_us = 0;

    ~Device() {
        tls.reset();
        if (fd >= 0) ::close(fd);
    }
};

LoadGen::LoadGen(LoadGenConfig cfg) : cfg_(std::move(cfg)) {}
LoadGen::~LoadGen() = default;

bool LoadGen::connect_all(std::string* err) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg_.port);
    if (::inet_pton(AF_INET, cfg_.host.c_str(), &addr.sin_addr) != 1) {
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(cfg_.host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
            if (err) *err = "cannot resolve " + cfg_.host;
            return false;
        }
        addr.sin_addr = reinterpret_cast<const sockaddr_in*>(res->ai_addr)->sin_addr;
        ::freeaddrinfo(res);
    }
    const std::string server_name = cfg_.tls_server_name.empty() ? cfg_.host : cfg_.tls_server_name;

    devs_ = std::make_unique<Device[]>(cfg_.devices);
    for (std::size_t i = 0; i < cfg_.devices; ++i) {
        Device& d = devs_[i];
        d.id = static_cast<std::uint16_t>(cfg_.first_device_id + i);
        d.session = static_cast<std::uint16_t>(0x4C00u + (i & 0xFF));
        d.sensors = std::make_unique<SensorBank>(4, 0x5EED0000ull + d.id);
        if (!cfg_.tls_dir.empty()) {
            const std::string base = cfg_.tls_dir + "/device-" + std::to_string(d.id);
            d.ctx = tls::Context::create(tls::Context::Role::Client,
                                         {cfg_.tls_dir + "/ca.crt", base + ".crt", base + ".key"}, err);
            if (!d.ctx) return false;
        }
    }

    // Start every connect at once (non-blocking), then drive connects and
    // handshakes together until all are done: the collector sees the same
    // burst a fleet produces when it comes back after an outage.
    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + std::chrono::milliseconds(static_cast<long>(cfg_.connect_timeout_s * 1000));
    for (std::size_t i = 0; i < cfg_.devices; ++i) {
        Device& d = devs_[i];
        d.fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (d.fd < 0) {
            if (err) *err = std::string("socket: ") + std::strerror(errno) + " (raise ulimit -n?)";
            return false;
        }
        set_nonblocking(d.fd);
        int one = 1;
        ::setsockopt(d.fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#if defined(SO_NOSIGPIPE)
        ::setsockopt(d.fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
        if (::connect(d.fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 && errno != EINPROGRESS) {
            d.state = Device::State::Failed;
        }
    }

    std::vector<pollfd> pfds;
    std::vector<std::size_t> who;
    for (;;) {
        pfds.clear();
        who.clear();
        for (std::size_t i = 0; i < cfg_.devices; ++i) {
            Device& d = devs_[i];
            short ev = 0;
            if (d.state == Device::State::Connecting) ev = POLLOUT;
            if (d.state == Device::State::Handshaking) ev = POLLIN | POLLOUT;
            if (ev != 0) {
                pfds.push_back({d.fd, ev, 0});
                who.push_back(i);
            }
        }
        if (pfds.empty()) break;
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0) break;
        if (::poll(pfds.data(), pfds.size(), static_cast<int>(std::min<long>(left.count(), 100))) < 0) continue;
        for (std::size_t k = 0; k < pfds.size(); ++k) {
            if (pfds[k].revents == 0) continue;
            Device& d = devs_[who[k]];
            if (d.state == Device::State::Connecting) {
                int soerr = 0;
                socklen_t len = sizeof soerr;
                ::getsockopt(d.fd, SOL_SOCKET, SO_ERROR, &soerr, &len);
                if (soerr != 0) {
                    d.state = Device::State::Failed;
                    continue;
                }
                if (!d.ctx) {
                    d.state = Device::State::Ready;
                    continue;
                }
                d.tls = tls::Session::client(*d.ctx, d.fd, server_name, err);
                d.state = d.tls.valid() ? Device::State::Handshaking : Device::State::Failed;
            }
            if (d.state == Device::State::Handshaking) {
                const tls::Io io = d.tls.handshake();
                if (io == tls::Io::Ok) d.state = Device::State::Ready;
                if (io == tls::Io::Error || io == tls::Io::Closed) {
                    if (err) *err = d.tls.error();
                    d.state = Device::State::Failed;
                }
            }
        }
    }
    stats_.connect_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    for (std::size_t i = 0; i < cfg_.devices; ++i) {
        if (devs_[i].state == Device::State::Ready) {
            ++stats_.devices_connected;
        } else {
            ++stats_.connect_failures;
            devs_[i].state = Device::State::Failed;
        }
    }
    if (stats_.devices_connected == 0) {
        if (err && err->empty()) *err = "no device could connect to " + cfg_.host + ":" + std::to_string(cfg_.port);
        return false;
    }
    return true;
}

void LoadGen::flush(Device& d) {
    std::size_t off = 0;
    while (off < d.out.size()) {
        if (d.tls.valid()) {
            std::size_t n = 0;
            const tls::Io io = d.tls.write(d.out.data() + off, d.out.size() - off, n);
            off += n;
            if (io == tls::Io::Ok) continue;
            if (io == tls::Io::Error || io == tls::Io::Closed) d.state = Device::State::Failed;
            break;
        }
        const ssize_t n = ::send(d.fd, d.out.data() + off, d.out.size() - off, kSendFlags);
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) d.state = Device::State::Failed;
        break;
    }
    stats_.bytes_sent += off;
    d.out.erase(d.out.begin(), d.out.begin() + static_cast<std::ptrdiff_t>(off));
    if (d.state == Device::State::Failed) ++stats_.disconnects;
}

void LoadGen::drain(Device& d, bool closing) {
    std::uint8_t buf[4096];
    for (;;) {
        if (d.tls.valid()) {
            std::size_t n = 0;
            const tls::Io io = d.tls.read(buf, sizeof buf, n);
            stats_.bytes_received += n;
            if (io == tls::Io::Ok) continue;
            if (io == tls::Io::Error || io == tls::Io::Closed) {
                d.state = Device::State::Failed;
                if (!closing) ++stats_.disconnects;
            }
            return;
        }
        const ssize_t n = ::recv(d.fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n > 0) {
            stats_.bytes_received += static_cast<std::uint64_t>(n);
            continue;
        }
        if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            d.state = Device::State::Failed;
            if (!closing) ++stats_.disconnects;  // at the end, the collector closing is expected
        }
        return;
    }
}

void LoadGen::send_phase(const std::atomic<bool>& stop) {
    const std::size_t per_frame = std::max<std::size_t>(1, std::min(cfg_.records_per_frame, proto::kMaxRecords));
    const auto interval_us = static_cast<std::uint64_t>(1e6 * static_cast<double>(per_frame) / cfg_.rate_hz);
    const std::uint64_t start = now_us();
    const auto end = start + static_cast<std::uint64_t>(cfg_.duration_s * 1e6);
    // Stagger: device i first sends at start + i * interval / devices, so
    // frames arrive evenly spread rather than all at once.
    for (std::size_t i = 0; i < cfg_.devices; ++i) {
        devs_[i].next_due_us = start + interval_us * i / cfg_.devices;
    }
    std::vector<proto::Reading> readings(per_frame);
    std::vector<std::uint8_t> frame(proto::frame_size_for(per_frame));
    std::size_t cursor = 0;  // devices fall due in index order, cyclically
    std::uint64_t next_drain = start;
    constexpr std::uint64_t kDrainEveryUs = 20'000;

    while (!stop.load(std::memory_order_relaxed)) {
        std::uint64_t now = now_us();
        if (now >= end) break;
        // Everything that's due, in order.
        for (std::size_t guard = 0; guard < cfg_.devices && devs_[cursor].next_due_us <= now; ++guard) {
            Device& d = devs_[cursor];
            d.next_due_us += interval_us;
            cursor = (cursor + 1 == cfg_.devices) ? 0 : cursor + 1;
            if (d.state != Device::State::Ready) continue;
            if (d.out.size() + frame.size() > cfg_.max_buffered) {
                ++stats_.stalled;  // the collector isn't keeping up with this device
                flush(d);
                continue;
            }
            for (std::size_t r = 0; r < per_frame; ++r) readings[r] = d.sensors->next(now);
            proto::FrameHeader h;
            h.device_id = d.id;
            h.session_id = d.session;
            h.seq = d.seq++;
            const std::size_t n = proto::encode_frame(h, readings.data(), per_frame, frame.data(), frame.size());
            d.out.insert(d.out.end(), frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(n));
            // Counted when queued; anything still unsent at the very end is
            // taken back off below.
            ++stats_.frames_sent;
            stats_.records_sent += per_frame;
            flush(d);
        }
        now = now_us();
        if (now >= next_drain) {
            for (std::size_t i = 0; i < cfg_.devices; ++i) {
                Device& d = devs_[i];
                if (d.state != Device::State::Ready) continue;
                if (!d.out.empty()) flush(d);
                drain(d);
            }
            next_drain = now + kDrainEveryUs;
        }
        const std::uint64_t wake = std::min(devs_[cursor].next_due_us, next_drain);
        now = now_us();
        if (wake > now) std::this_thread::sleep_for(std::chrono::microseconds(std::min<std::uint64_t>(wake - now, 5000)));
    }
    stats_.send_s = static_cast<double>(now_us() - start) / 1e6;

    // Flush what is still buffered (bounded), then close cleanly.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (bool pending = true; pending && std::chrono::steady_clock::now() < deadline;) {
        pending = false;
        for (std::size_t i = 0; i < cfg_.devices; ++i) {
            Device& d = devs_[i];
            if (d.state != Device::State::Ready || d.out.empty()) continue;
            flush(d);
            pending = pending || !d.out.empty();
        }
        if (pending) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    for (std::size_t i = 0; i < cfg_.devices; ++i) {
        Device& d = devs_[i];
        const std::size_t unsent = d.out.size() / frame.size();  // every frame has the same size
        stats_.frames_sent -= unsent;
        stats_.records_sent -= unsent * per_frame;
        if (d.state == Device::State::Ready) {
            d.tls.shutdown();
            ::shutdown(d.fd, SHUT_WR);
        }
    }
    // Let the collector read to the end of each stream before the sockets
    // close: a close with unread ACKs would send a RST, and a RST can make
    // the collector drop the tail it hasn't read yet.
    const auto drain_until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < drain_until) {
        bool open = false;
        for (std::size_t i = 0; i < cfg_.devices; ++i) {
            Device& d = devs_[i];
            if (d.state != Device::State::Ready) continue;
            drain(d, /*closing=*/true);
            open = open || d.state == Device::State::Ready;
        }
        if (!open) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
}

bool LoadGen::run(const std::atomic<bool>& stop, std::string* err, void (*on_connected)(const LoadGenStats&)) {
    if (cfg_.devices == 0 || cfg_.rate_hz <= 0) {
        if (err) *err = "need at least one device and a positive rate";
        return false;
    }
    if (!cfg_.tls_dir.empty() && !tls::available()) {
        if (err) *err = "this build has no TLS support";
        return false;
    }
    if (!connect_all(err)) return false;
    if (on_connected != nullptr) on_connected(stats_);
    send_phase(stop);
    return true;
}

}  // namespace etg
