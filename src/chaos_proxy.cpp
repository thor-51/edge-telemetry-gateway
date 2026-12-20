#include "etg/chaos_proxy.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <deque>
#include <memory>
#include <utility>
#include <vector>

#include "etg/clock.hpp"
#include "etg/sensor.hpp"

namespace etg {

namespace {

#if defined(MSG_NOSIGNAL)
constexpr int kNoSignal = MSG_NOSIGNAL;
#else
constexpr int kNoSignal = 0;
#endif

// Stop reading from a side once this much is queued for the other side, so a
// slow receiver pushes back on the sender instead of growing the queue.
constexpr std::size_t kMaxQueuedBytes = 4 * 1024 * 1024;

void set_nonblocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

void set_nosigpipe(int fd) {
#if defined(SO_NOSIGPIPE)
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#else
    (void)fd;
#endif
}

// Close so that the peer gets a RST and loses anything not yet read: the
// abrupt failure (crash, NAT timeout, cable pull) that the proxy simulates.
void abort_socket(Socket& s) {
    if (!s.valid()) return;
    linger lg{};
    lg.l_onoff = 1;
    lg.l_linger = 0;
    ::setsockopt(s.get(), SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    s.reset();
}

// An IPv4 address, or a host name resolved to its first IPv4 address (in
// Docker, the collector is reached by its service name).
bool make_addr(const std::string& host, std::uint16_t port, sockaddr_in& addr) {
    addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) == 1) return true;
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) return false;
    addr.sin_addr = reinterpret_cast<const sockaddr_in*>(res->ai_addr)->sin_addr;
    ::freeaddrinfo(res);
    return true;
}

struct Chunk {
    std::uint64_t due_us = 0;
    std::vector<std::uint8_t> data;
    std::size_t off = 0;
};

// out = [src, src + n), n > 0. Written as resize + memcpy rather than
// vector::assign, which GCC 12 at -O3 wrongly reports as possibly passing a
// null pointer to memmove (-Wnonnull) when the vector starts out empty.
void copy_into(std::vector<std::uint8_t>& out, const std::uint8_t* src, std::size_t n) {
    out.resize(n);
    std::memcpy(out.data(), src, n);
}

// One direction of a relayed TCP connection.
struct Direction {
    std::deque<Chunk> queue;
    std::size_t queued = 0;
    bool src_eof = false;  // the sending side has finished
    bool shut = false;     // we have passed the finish on (shutdown(SHUT_WR))
};

struct Pair {
    Socket client;
    Socket upstream;
    Direction to_upstream;  // client -> upstream
    Direction to_client;    // upstream -> client
    std::uint64_t reset_at_us = 0;  // 0 = never
    bool dead = false;
};

// Sends every chunk that is due. Returns false on a hard socket error.
bool flush(Direction& d, int fd, std::uint64_t now, std::uint64_t& counter) {
    while (!d.queue.empty() && d.queue.front().due_us <= now) {
        Chunk& c = d.queue.front();
        const ssize_t n = ::send(fd, c.data.data() + c.off, c.data.size() - c.off, MSG_DONTWAIT | kNoSignal);
        if (n > 0) {
            c.off += static_cast<std::size_t>(n);
            d.queued -= static_cast<std::size_t>(n);
            counter += static_cast<std::uint64_t>(n);
            if (c.off == c.data.size()) d.queue.pop_front();
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return true;
        return false;
    }
    return true;
}

}  // namespace

ChaosProxy::ChaosProxy(ChaosConfig cfg) : cfg_(std::move(cfg)) {}

bool ChaosProxy::open(std::string* err) {
    auto fail = [&](const char* what) {
        if (err) *err = std::string(what) + ": " + std::strerror(errno);
        listen_.reset();
        return false;
    };
    listen_.reset(::socket(AF_INET, cfg_.proto == Proto::Tcp ? SOCK_STREAM : SOCK_DGRAM, 0));
    if (!listen_.valid()) return fail("socket");
    int one = 1;
    ::setsockopt(listen_.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr{};
    if (!make_addr(cfg_.listen_host, cfg_.listen_port, addr)) {
        errno = EINVAL;
        return fail("listen address");
    }
    if (::bind(listen_.get(), reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) return fail("bind");
    if (cfg_.proto == Proto::Tcp && ::listen(listen_.get(), 16) != 0) return fail("listen");
    socklen_t len = sizeof addr;
    ::getsockname(listen_.get(), reinterpret_cast<sockaddr*>(&addr), &len);
    bound_port_ = ntohs(addr.sin_port);
    set_nonblocking(listen_.get());
    return true;
}

ChaosStats ChaosProxy::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    return stats_;
}

void ChaosProxy::run(const std::atomic<bool>& stop) {
    if (cfg_.proto == Proto::Tcp) {
        run_tcp(stop);
    } else {
        run_udp(stop);
    }
}

void ChaosProxy::run_tcp(const std::atomic<bool>& stop) {
    XorShift64 rng(cfg_.seed);
    std::vector<std::unique_ptr<Pair>> pairs;
    std::vector<pollfd> pfds;
    std::vector<std::pair<Pair*, bool>> owners;  // pfd index -> (pair, is_client)
    std::array<std::uint8_t, 64 * 1024> buf{};
    const std::uint64_t delay_us = static_cast<std::uint64_t>(cfg_.delay_ms) * 1000;
    auto schedule_reset = [&](std::uint64_t now) -> std::uint64_t {
        if (cfg_.reset_every_ms == 0) return 0;
        const double factor = 0.5 + rng.uniform();  // +/-50% jitter
        return now + static_cast<std::uint64_t>(factor * cfg_.reset_every_ms * 1000.0);
    };

    while (!stop.load(std::memory_order_acquire)) {
        const std::uint64_t now = now_us();
        std::uint64_t up_bytes = 0, down_bytes = 0, resets = 0;

        for (auto& p : pairs) {
            if (p->reset_at_us != 0 && now >= p->reset_at_us) {
                abort_socket(p->client);
                abort_socket(p->upstream);
                p->dead = true;
                ++resets;
                continue;
            }
            if (!flush(p->to_upstream, p->upstream.get(), now, up_bytes) ||
                !flush(p->to_client, p->client.get(), now, down_bytes)) {
                abort_socket(p->client);
                abort_socket(p->upstream);
                p->dead = true;
                continue;
            }
            // Pass a half-close on once everything before it has been delivered.
            for (auto [dir, fd] : {std::pair<Direction*, int>{&p->to_upstream, p->upstream.get()},
                                   std::pair<Direction*, int>{&p->to_client, p->client.get()}}) {
                if (dir->src_eof && dir->queue.empty() && !dir->shut) {
                    ::shutdown(fd, SHUT_WR);
                    dir->shut = true;
                }
            }
            if (p->to_upstream.shut && p->to_client.shut) p->dead = true;  // clean close
        }
        for (std::size_t i = 0; i < pairs.size();) {
            if (pairs[i]->dead) {
                pairs.erase(pairs.begin() + static_cast<std::ptrdiff_t>(i));
            } else {
                ++i;
            }
        }
        if (up_bytes || down_bytes || resets) {
            std::lock_guard<std::mutex> lock(mu_);
            stats_.bytes_to_upstream += up_bytes;
            stats_.bytes_to_client += down_bytes;
            stats_.resets += resets;
        }

        pfds.clear();
        owners.clear();
        pfds.push_back({listen_.get(), POLLIN, 0});
        owners.push_back({nullptr, false});
        bool anything_queued = false;
        for (auto& p : pairs) {
            anything_queued |= !p->to_upstream.queue.empty() || !p->to_client.queue.empty();
            if (!p->to_upstream.src_eof && p->to_upstream.queued < kMaxQueuedBytes) {
                pfds.push_back({p->client.get(), POLLIN, 0});
                owners.push_back({p.get(), true});
            }
            if (!p->to_client.src_eof && p->to_client.queued < kMaxQueuedBytes) {
                pfds.push_back({p->upstream.get(), POLLIN, 0});
                owners.push_back({p.get(), false});
            }
        }
        // Short timeout while data is waiting out its delay; 1 ms granularity.
        if (::poll(pfds.data(), pfds.size(), anything_queued ? 1 : 10) <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            Socket client(::accept(listen_.get(), nullptr, nullptr));
            if (client.valid()) {
                // Resolved for every connection: if the collector restarts at
                // a new address (as a container can), new connections follow.
                sockaddr_in up_addr{};
                Socket upstream(::socket(AF_INET, SOCK_STREAM, 0));
                if (upstream.valid() && make_addr(cfg_.upstream_host, cfg_.upstream_port, up_addr) &&
                    ::connect(upstream.get(), reinterpret_cast<sockaddr*>(&up_addr), sizeof up_addr) == 0) {
                    int one = 1;
                    ::setsockopt(client.get(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                    ::setsockopt(upstream.get(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                    for (int fd : {client.get(), upstream.get()}) {
                        set_nonblocking(fd);
                        set_nosigpipe(fd);
                    }
                    auto p = std::make_unique<Pair>();
                    p->client = std::move(client);
                    p->upstream = std::move(upstream);
                    p->reset_at_us = schedule_reset(now_us());
                    pairs.push_back(std::move(p));
                    std::lock_guard<std::mutex> lock(mu_);
                    ++stats_.connections;
                } else {
                    abort_socket(client);  // upstream down: refuse like a dead server
                }
            }
        }

        const std::uint64_t read_at = now_us();
        for (std::size_t i = 1; i < pfds.size(); ++i) {
            if (!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            Pair* p = owners[i].first;
            if (p->dead) continue;
            Direction& dir = owners[i].second ? p->to_upstream : p->to_client;
            const ssize_t n = ::recv(pfds[i].fd, buf.data(), buf.size(), MSG_DONTWAIT);
            if (n > 0) {
                Chunk c;
                c.due_us = read_at + delay_us;
                copy_into(c.data, buf.data(), static_cast<std::size_t>(n));
                dir.queued += static_cast<std::size_t>(n);
                dir.queue.push_back(std::move(c));
            } else if (n == 0) {
                dir.src_eof = true;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                abort_socket(p->client);
                abort_socket(p->upstream);
                p->dead = true;
            }
        }
    }
}

void ChaosProxy::run_udp(const std::atomic<bool>& stop) {
    XorShift64 rng(cfg_.seed);
    std::deque<Chunk> queue;
    std::array<std::uint8_t, 64 * 1024> buf{};
    const std::uint64_t delay_us = static_cast<std::uint64_t>(cfg_.delay_ms) * 1000;

    Socket upstream(::socket(AF_INET, SOCK_DGRAM, 0));
    sockaddr_in up_addr{};
    if (!upstream.valid() || !make_addr(cfg_.upstream_host, cfg_.upstream_port, up_addr) ||
        ::connect(upstream.get(), reinterpret_cast<sockaddr*>(&up_addr), sizeof up_addr) != 0) {
        return;
    }

    while (!stop.load(std::memory_order_acquire)) {
        const std::uint64_t now = now_us();
        std::uint64_t forwarded = 0;
        while (!queue.empty() && queue.front().due_us <= now) {
            const Chunk& c = queue.front();
            if (::send(upstream.get(), c.data.data(), c.data.size(), MSG_DONTWAIT) < 0 &&
                (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;  // retry on the next pass
            }
            ++forwarded;
            queue.pop_front();
        }
        if (forwarded) {
            std::lock_guard<std::mutex> lock(mu_);
            stats_.udp_forwarded += forwarded;
        }

        pollfd pfd{listen_.get(), POLLIN, 0};
        if (::poll(&pfd, 1, queue.empty() ? 10 : 1) <= 0) continue;
        std::uint64_t dropped = 0;
        for (int i = 0; i < 1024; ++i) {
            const ssize_t n = ::recv(listen_.get(), buf.data(), buf.size(), MSG_DONTWAIT);
            if (n <= 0) break;
            if (cfg_.udp_drop_rate > 0.0 && rng.uniform() < cfg_.udp_drop_rate) {
                ++dropped;
                continue;
            }
            Chunk c;
            c.due_us = now_us() + delay_us;
            copy_into(c.data, buf.data(), static_cast<std::size_t>(n));
            queue.push_back(std::move(c));
        }
        if (dropped) {
            std::lock_guard<std::mutex> lock(mu_);
            stats_.udp_dropped += dropped;
        }
    }
}

}  // namespace etg
