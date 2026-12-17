#include "etg/transport.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <utility>

namespace etg {

namespace {

// Linux reports a dead peer through EPIPE + SIGPIPE; ask for the error only.
#if defined(MSG_NOSIGNAL)
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif

void set_nosigpipe(int fd) {
#if defined(SO_NOSIGPIPE)  // macOS / BSD
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#else
    (void)fd;
#endif
}

bool set_nonblocking(int fd, bool on) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    const int wanted = on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return ::fcntl(fd, F_SETFL, wanted) == 0;
}

}  // namespace

const char* to_string(Proto p) noexcept { return p == Proto::Tcp ? "tcp" : "udp"; }

bool parse_proto(const std::string& s, Proto& out) noexcept {
    if (s == "tcp") { out = Proto::Tcp; return true; }
    if (s == "udp") { out = Proto::Udp; return true; }
    return false;
}

void Socket::reset(int fd) noexcept {
    if (fd_ >= 0) ::close(fd_);
    fd_ = fd;
}

Transport::Transport(Proto proto, std::string host, std::uint16_t port, int connect_timeout_ms,
                     int send_timeout_ms)
    : proto_(proto),
      host_(std::move(host)),
      port_(port),
      connect_timeout_ms_(connect_timeout_ms),
      send_timeout_ms_(send_timeout_ms) {}

bool Transport::connect() {
    if (sock_.valid()) return true;

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = proto_ == Proto::Tcp ? SOCK_STREAM : SOCK_DGRAM;
    addrinfo* res = nullptr;
    char port_str[8];
    std::snprintf(port_str, sizeof port_str, "%u", static_cast<unsigned>(port_));
    if (::getaddrinfo(host_.c_str(), port_str, &hints, &res) != 0 || res == nullptr) {
        last_errno_ = EHOSTUNREACH;
        return false;
    }

    for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        Socket s(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
        if (!s.valid()) { last_errno_ = errno; continue; }
        set_nosigpipe(s.get());

        if (proto_ == Proto::Udp) {
            // A "connected" UDP socket lets us use send() and filters replies.
            if (::connect(s.get(), ai->ai_addr, ai->ai_addrlen) == 0) {
                sock_ = std::move(s);
                break;
            }
            last_errno_ = errno;
            continue;
        }

        // TCP: non-blocking connect so a dead host costs at most the timeout,
        // not the kernel's ~2 minute SYN retry budget.
        set_nonblocking(s.get(), true);
        int rc = ::connect(s.get(), ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            pollfd pfd{s.get(), POLLOUT, 0};
            rc = ::poll(&pfd, 1, connect_timeout_ms_);
            if (rc == 1) {
                int err = 0;
                socklen_t len = sizeof err;
                ::getsockopt(s.get(), SOL_SOCKET, SO_ERROR, &err, &len);
                rc = err == 0 ? 0 : -1;
                if (err) errno = err;
            } else {
                if (rc == 0) errno = ETIMEDOUT;
                rc = -1;
            }
        }
        if (rc != 0) { last_errno_ = errno; continue; }

        set_nonblocking(s.get(), false);
        int one = 1;
        // Frames are already batched; do not let Nagle add another delay.
        ::setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        ::setsockopt(s.get(), SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
        timeval tv{};
        tv.tv_sec = send_timeout_ms_ / 1000;
        tv.tv_usec = (send_timeout_ms_ % 1000) * 1000;
        ::setsockopt(s.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        sock_ = std::move(s);
        break;
    }
    ::freeaddrinfo(res);
    return sock_.valid();
}

SendResult Transport::send_all(const std::uint8_t* data, std::size_t len) noexcept {
    if (!sock_.valid()) return SendResult::Failed;

    if (proto_ == Proto::Udp) {
        // One frame per datagram. ECONNREFUSED (no listener) is reported on a
        // later send; the frame is lost either way, which UDP mode accepts.
        const ssize_t n = ::send(sock_.get(), data, len, kSendFlags);
        if (n == static_cast<ssize_t>(len)) return SendResult::Ok;
        last_errno_ = errno;
        return SendResult::Failed;
    }

    std::size_t sent = 0;
    while (sent < len) {
        const ssize_t n = ::send(sock_.get(), data + sent, len - sent, kSendFlags);
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        // EAGAIN here means SO_SNDTIMEO expired: the link is stalled. Treat it
        // like a broken connection; the frame is resent after reconnect.
        last_errno_ = n < 0 ? errno : EPIPE;
        sock_.reset();
        return SendResult::Failed;
    }
    return SendResult::Ok;
}

long Transport::recv_some(std::uint8_t* buf, std::size_t cap) noexcept {
    if (!sock_.valid()) return -1;
    for (;;) {
        const ssize_t n = ::recv(sock_.get(), buf, cap, MSG_DONTWAIT);
        if (n > 0) return static_cast<long>(n);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        last_errno_ = n == 0 ? ECONNRESET : errno;
        sock_.reset();
        return -1;
    }
}

void Transport::close_gracefully(int timeout_ms) noexcept {
    if (!sock_.valid()) return;
    if (proto_ == Proto::Tcp && ::shutdown(sock_.get(), SHUT_WR) == 0) {
        std::uint8_t sink[512];
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  deadline - std::chrono::steady_clock::now())
                                  .count();
            if (left <= 0) break;
            pollfd pfd{sock_.get(), POLLIN, 0};
            const int rc = ::poll(&pfd, 1, static_cast<int>(left));
            if (rc < 0 && errno == EINTR) continue;
            if (rc <= 0) break;
            const ssize_t n = ::recv(sock_.get(), sink, sizeof sink, 0);
            if (n > 0) continue;
            if (n < 0 && errno == EINTR) continue;
            break;  // EOF from the peer, or an error: either way we are done
        }
    }
    sock_.reset();
}

std::uint32_t Backoff::next_delay_ms() noexcept {
    // +/-20% jitter so a fleet of gateways does not reconnect in lockstep.
    rng_state_ ^= rng_state_ << 13;
    rng_state_ ^= rng_state_ >> 7;
    rng_state_ ^= rng_state_ << 17;
    const double jitter = 0.8 + 0.4 * static_cast<double>(rng_state_ % 1000) / 1000.0;
    const auto delay = static_cast<std::uint32_t>(current_ms_ * jitter);
    current_ms_ = std::min<std::uint32_t>(max_ms_, current_ms_ * 2);
    return delay;
}

}  // namespace etg
