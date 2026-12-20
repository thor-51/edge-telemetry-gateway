// Mutual TLS 1.3 for the TCP link, on top of OpenSSL 3.
//
// Both sides authenticate. The collector accepts only gateways whose
// certificate is signed by the fleet CA, and reads the gateway's device id
// from the certificate's common name ("etg-device-<id>"), so a device can
// only send data as itself. The gateway checks the collector's certificate
// against the same CA and against the host name or IP it dialled.
//
// OpenSSL types stay out of this header (forward declarations only), so code
// that includes it doesn't need OpenSSL's headers.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

struct ssl_st;
struct ssl_ctx_st;

namespace etg::tls {

// True when the library was built with TLS support (ETG_TLS=ON).
bool available() noexcept;

struct Files {
    std::string ca;    // PEM: CA certificate(s) the peer must chain to
    std::string cert;  // PEM: our certificate (chain), leaf first
    std::string key;   // PEM: our private key
};

// Common name prefix that carries a device id: "etg-device-42".
inline constexpr const char* kDeviceCnPrefix = "etg-device-";

// An SSL_CTX configured for one role. Created once at startup; shared by
// every connection of that role. Thread-safe to use concurrently.
class Context {
public:
    enum class Role { Client, Server };

    // Loads and checks the files (key matches cert, CA readable). Returns
    // nullptr and fills err on failure.
    static std::shared_ptr<const Context> create(Role role, const Files& files, std::string* err);

    ~Context();
    Context(const Context&) = delete;
    Context& operator=(const Context&) = delete;

    ssl_ctx_st* get() const noexcept { return ctx_; }
    Role role() const noexcept { return role_; }

private:
    Context(ssl_ctx_st* ctx, Role role) noexcept : ctx_(ctx), role_(role) {}
    ssl_ctx_st* ctx_;
    Role role_;
};

// Outcome of one non-blocking TLS operation.
enum class Io {
    Ok,         // progress made (bytes moved, or handshake complete)
    WantRead,   // retry when the socket is readable
    WantWrite,  // retry when the socket is writable
    Closed,     // peer sent close_notify, or the TCP stream ended
    Error,      // protocol, certificate or socket error (see Session::error)
};

// One TLS connection over a non-blocking socket the caller owns. Move-only.
class Session {
public:
    Session() noexcept = default;
    // Client side: `server_name` is checked against the peer certificate
    // (as an IP address if it parses as one, else as a DNS name).
    static Session client(const Context& ctx, int fd, const std::string& server_name, std::string* err);
    static Session server(const Context& ctx, int fd, std::string* err);

    ~Session();
    Session(Session&& other) noexcept;
    Session& operator=(Session&& other) noexcept;
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    bool valid() const noexcept { return ssl_ != nullptr; }
    void reset() noexcept;

    // Drives the handshake one step. Io::Ok once it is complete.
    Io handshake() noexcept;
    // Writes up to len bytes (partial writes allowed). After WantWrite or
    // WantRead, retry with the same unsent bytes.
    Io write(const std::uint8_t* data, std::size_t len, std::size_t& written) noexcept;
    Io read(std::uint8_t* buf, std::size_t cap, std::size_t& got) noexcept;
    // Sends close_notify (best effort, non-blocking).
    void shutdown() noexcept;

    // After the handshake: device id from the peer certificate's CN, or -1
    // if it has none in the "etg-device-<id>" form.
    int peer_device_id() const noexcept;
    // Negotiated protocol and cipher, e.g. "TLSv1.3 TLS_AES_128_GCM_SHA256".
    std::string describe() const;
    // Why the last operation returned Io::Error (OpenSSL's error text,
    // including the certificate verification result if that failed).
    const std::string& error() const noexcept { return error_; }

private:
    Io classify(int rc, const char* what) noexcept;
    ssl_st* ssl_ = nullptr;
    std::string error_;
};

// Device id from a PEM certificate file's CN, or -1. Lets a gateway refuse
// to start with a certificate issued for another device.
int device_id_from_cert_file(const std::string& path, std::string* err);

}  // namespace etg::tls
