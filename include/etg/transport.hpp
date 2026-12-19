// Network transport for the edge side: TCP (reliable stream, reconnects) or
// UDP (fire and forget, loss is detected by the collector from seq gaps).
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace etg {

enum class Proto { Tcp, Udp };

const char* to_string(Proto p) noexcept;
bool parse_proto(const std::string& s, Proto& out) noexcept;

// RAII owner of a file descriptor. Move-only; closes on destruction.
class Socket {
public:
    Socket() noexcept = default;
    explicit Socket(int fd) noexcept : fd_(fd) {}
    ~Socket() { reset(); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept : fd_(other.release()) {}
    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }

    int get() const noexcept { return fd_; }
    bool valid() const noexcept { return fd_ >= 0; }
    int release() noexcept {
        const int fd = fd_;
        fd_ = -1;
        return fd;
    }
    void reset(int fd = -1) noexcept;

private:
    int fd_ = -1;
};

enum class SendResult { Ok, Failed };

class Transport {
public:
    Transport(Proto proto, std::string host, std::uint16_t port, int connect_timeout_ms = 1000,
              int send_timeout_ms = 2000);

    // Opens the socket (and for TCP, completes the handshake within the
    // timeout). Returns true on success. Safe to call repeatedly.
    bool connect();
    bool connected() const noexcept { return sock_.valid(); }
    void close() noexcept { sock_.reset(); }

    // Sends the whole buffer or fails. On a TCP failure the socket is closed
    // so the caller can reconnect and resend. No heap use.
    SendResult send_all(const std::uint8_t* data, std::size_t len) noexcept;

    // Non-blocking read of whatever the peer has sent (TCP: collector ACKs).
    // Returns bytes read, 0 if nothing is waiting, or -1 if the connection
    // closed or failed (the socket is then closed).
    long recv_some(std::uint8_t* buf, std::size_t cap) noexcept;

    // Orderly TCP shutdown: half-close our side, read and discard whatever
    // the peer still sends until it closes too (or the timeout passes), then
    // close. Closing a socket with unread data in it makes the kernel send a
    // RST, and a RST makes the peer discard data it has received but not yet
    // read: the tail of our stream.
    void close_gracefully(int timeout_ms) noexcept;

    Proto proto() const noexcept { return proto_; }
    int fd() const noexcept { return sock_.get(); }  // -1 when not connected
    int last_errno() const noexcept { return last_errno_; }

private:
    Proto proto_;
    std::string host_;
    std::uint16_t port_;
    int connect_timeout_ms_;
    int send_timeout_ms_;
    Socket sock_;
    int last_errno_ = 0;
};

// Exponential backoff with jitter for reconnect attempts.
class Backoff {
public:
    Backoff(std::uint32_t initial_ms, std::uint32_t max_ms, std::uint64_t seed) noexcept
        : initial_ms_(initial_ms), max_ms_(max_ms), current_ms_(initial_ms), rng_state_(seed | 1) {}

    // Returns the delay to wait now, then doubles the next one (capped).
    std::uint32_t next_delay_ms() noexcept;
    void reset() noexcept { current_ms_ = initial_ms_; }
    std::uint32_t current_ms() const noexcept { return current_ms_; }

private:
    std::uint32_t initial_ms_;
    std::uint32_t max_ms_;
    std::uint32_t current_ms_;
    std::uint64_t rng_state_;
};

}  // namespace etg
