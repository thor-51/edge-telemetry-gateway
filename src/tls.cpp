#include "etg/tls.hpp"

#if ETG_HAVE_TLS

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <utility>

namespace etg::tls {

namespace {

#if defined(MSG_NOSIGNAL)
constexpr int kNoSignal = MSG_NOSIGNAL;
#else
constexpr int kNoSignal = 0;  // macOS: the socket has SO_NOSIGPIPE set instead
#endif

// Drains OpenSSL's per-thread error queue into one line.
std::string openssl_errors() {
    std::string out;
    while (const unsigned long e = ERR_get_error()) {
        char buf[256];
        ERR_error_string_n(e, buf, sizeof buf);
        if (!out.empty()) out += "; ";
        out += buf;
    }
    return out;
}

// ---- A socket BIO that never raises SIGPIPE ----------------------------------
// OpenSSL's own socket BIO writes with write(), which on Linux kills the
// process with SIGPIPE when the peer has reset the connection. This one uses
// send(MSG_NOSIGNAL), like the plaintext path, so a dead peer is just an
// error. The fd is stored in the BIO's data pointer; the BIO never closes it.

int bio_fd(BIO* b) { return static_cast<int>(reinterpret_cast<std::intptr_t>(BIO_get_data(b))); }

bool retryable(int err) { return err == EAGAIN || err == EWOULDBLOCK || err == EINTR; }

int bio_write(BIO* b, const char* data, int len) {
    BIO_clear_retry_flags(b);
    const ssize_t n = ::send(bio_fd(b), data, static_cast<std::size_t>(len), kNoSignal);
    if (n < 0 && retryable(errno)) BIO_set_retry_write(b);
    return static_cast<int>(n);
}

int bio_read(BIO* b, char* buf, int len) {
    BIO_clear_retry_flags(b);
    const ssize_t n = ::recv(bio_fd(b), buf, static_cast<std::size_t>(len), 0);
    if (n < 0 && retryable(errno)) BIO_set_retry_read(b);
    return static_cast<int>(n);
}

long bio_ctrl(BIO* b, int cmd, long, void* ptr) {
    switch (cmd) {
        case BIO_CTRL_FLUSH:
            return 1;  // send() doesn't buffer in user space
        case BIO_C_GET_FD:
            if (ptr != nullptr) *static_cast<int*>(ptr) = bio_fd(b);
            return bio_fd(b);
        default:
            return 0;
    }
}

int bio_create(BIO* b) {
    BIO_set_init(b, 1);
    return 1;
}

BIO_METHOD* socket_method() {
    // Created once; C++11 guarantees thread-safe initialization.
    static BIO_METHOD* const method = [] {
        BIO_METHOD* m = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR,
                                     "etg-socket");
        BIO_meth_set_write(m, bio_write);
        BIO_meth_set_read(m, bio_read);
        BIO_meth_set_ctrl(m, bio_ctrl);
        BIO_meth_set_create(m, bio_create);
        return m;
    }();
    return method;
}

// ---- Device id in the certificate -------------------------------------------

int device_id_from_x509(X509* cert) {
    if (cert == nullptr) return -1;
    X509_NAME* name = X509_get_subject_name(cert);
    // Exactly one CN: with several, which one "is" the device is ambiguous.
    const int idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
    if (idx < 0 || X509_NAME_get_index_by_NID(name, NID_commonName, idx) >= 0) return -1;
    const ASN1_STRING* data = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, idx));
    const auto* s = reinterpret_cast<const char*>(ASN1_STRING_get0_data(data));
    const int len = ASN1_STRING_length(data);
    const auto prefix_len = static_cast<int>(std::strlen(kDeviceCnPrefix));
    if (len <= prefix_len || len > prefix_len + 5 || std::strncmp(s, kDeviceCnPrefix, prefix_len) != 0) return -1;
    long id = 0;
    for (int i = prefix_len; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return -1;
        id = id * 10 + (s[i] - '0');
    }
    if (len - prefix_len > 1 && s[prefix_len] == '0') return -1;  // no leading zeros: one spelling per id
    return id <= 0xFFFF ? static_cast<int>(id) : -1;
}

}  // namespace

bool available() noexcept { return true; }

// ---- Context ----------------------------------------------------------------

std::shared_ptr<const Context> Context::create(Role role, const Files& files, std::string* err) {
    auto fail = [&](const std::string& what) -> std::shared_ptr<const Context> {
        if (err) {
            const std::string detail = openssl_errors();
            *err = detail.empty() ? what : what + ": " + detail;
        }
        return nullptr;
    };
    ERR_clear_error();
    if (files.ca.empty() || files.cert.empty() || files.key.empty()) {
        return fail("TLS needs a CA file, a certificate and a key");
    }
    // Same rule as UDP keys (and SSH): a private key that other users can
    // read or write is refused, rather than used.
    struct stat st {};
    if (::stat(files.key.c_str(), &st) == 0 && (st.st_mode & 077) != 0) {
        return fail("private key " + files.key + " is readable or writable by other users; run chmod 600 on it");
    }

    SSL_CTX* raw = SSL_CTX_new(role == Role::Client ? TLS_client_method() : TLS_server_method());
    if (raw == nullptr) return fail("SSL_CTX_new");
    std::shared_ptr<const Context> ctx(new Context(raw, role));

    // TLS 1.3 only: no legacy ciphers or renegotiation to configure or get wrong.
    if (SSL_CTX_set_min_proto_version(raw, TLS1_3_VERSION) != 1) return fail("TLS 1.3 unavailable");
    if (SSL_CTX_load_verify_locations(raw, files.ca.c_str(), nullptr) != 1) {
        return fail("cannot load CA file " + files.ca);
    }
    if (SSL_CTX_use_certificate_chain_file(raw, files.cert.c_str()) != 1) {
        return fail("cannot load certificate " + files.cert);
    }
    if (SSL_CTX_use_PrivateKey_file(raw, files.key.c_str(), SSL_FILETYPE_PEM) != 1) {
        // OpenSSL already compares the key with the certificate here; say so
        // plainly, since it's the most common mistake.
        if (ERR_GET_REASON(ERR_peek_last_error()) == X509_R_KEY_VALUES_MISMATCH) {
            ERR_clear_error();
            return fail("private key " + files.key + " does not match certificate " + files.cert);
        }
        return fail("cannot load private key " + files.key);
    }
    if (SSL_CTX_check_private_key(raw) != 1) return fail("private key does not match certificate " + files.cert);

    if (role == Role::Server) {
        // Mutual TLS: no certificate, no connection.
        SSL_CTX_set_verify(raw, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        // No session tickets (resumption is a separate, measured change).
        SSL_CTX_set_num_tickets(raw, 0);
        if (STACK_OF(X509_NAME)* names = SSL_load_client_CA_file(files.ca.c_str())) {
            SSL_CTX_set_client_CA_list(raw, names);
        }
    } else {
        SSL_CTX_set_verify(raw, SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_session_cache_mode(raw, SSL_SESS_CACHE_OFF);
    }
    // Non-blocking writes: accept partial progress, and let a retry pass the
    // same bytes from a buffer that may have moved.
    SSL_CTX_set_mode(raw, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    return ctx;
}

Context::~Context() { SSL_CTX_free(ctx_); }

// ---- Session ----------------------------------------------------------------

namespace {
SSL* new_ssl(const Context& ctx, int fd, std::string* err) {
    ERR_clear_error();
    SSL* ssl = SSL_new(ctx.get());
    BIO* bio = ssl != nullptr ? BIO_new(socket_method()) : nullptr;
    if (bio == nullptr) {
        if (err) *err = "SSL_new: " + openssl_errors();
        SSL_free(ssl);
        return nullptr;
    }
    BIO_set_data(bio, reinterpret_cast<void*>(static_cast<std::intptr_t>(fd)));
    SSL_set_bio(ssl, bio, bio);  // the SSL owns the BIO from here
    return ssl;
}
}  // namespace

Session Session::client(const Context& ctx, int fd, const std::string& server_name, std::string* err) {
    Session s;
    s.ssl_ = new_ssl(ctx, fd, err);
    if (s.ssl_ == nullptr) return s;
    SSL_set_connect_state(s.ssl_);

    // Check the certificate against what we dialled: an IP address must be
    // in the certificate's IP SANs, a name in its DNS SANs.
    unsigned char addr[16];
    const bool is_ip = ::inet_pton(AF_INET, server_name.c_str(), addr) == 1 ||
                       ::inet_pton(AF_INET6, server_name.c_str(), addr) == 1;
    const int ok = is_ip ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s.ssl_), server_name.c_str())
                         : SSL_set1_host(s.ssl_, server_name.c_str()) &&
                               SSL_set_tlsext_host_name(s.ssl_, server_name.c_str());
    if (ok != 1) {
        if (err) *err = "cannot check server name '" + server_name + "': " + openssl_errors();
        s.reset();
    }
    return s;
}

Session Session::server(const Context& ctx, int fd, std::string* err) {
    Session s;
    s.ssl_ = new_ssl(ctx, fd, err);
    if (s.ssl_ != nullptr) SSL_set_accept_state(s.ssl_);
    return s;
}

Session::~Session() { reset(); }

Session::Session(Session&& other) noexcept
    : ssl_(std::exchange(other.ssl_, nullptr)), error_(std::move(other.error_)) {}

Session& Session::operator=(Session&& other) noexcept {
    if (this != &other) {
        reset();
        ssl_ = std::exchange(other.ssl_, nullptr);
        error_ = std::move(other.error_);
    }
    return *this;
}

void Session::reset() noexcept {
    SSL_free(ssl_);  // also frees the BIO; the fd stays open (the caller owns it)
    ssl_ = nullptr;
}

Io Session::classify(int rc, const char* what) noexcept {
    switch (SSL_get_error(ssl_, rc)) {
        case SSL_ERROR_WANT_READ:
            return Io::WantRead;
        case SSL_ERROR_WANT_WRITE:
            return Io::WantWrite;
        case SSL_ERROR_ZERO_RETURN:
            return Io::Closed;
        case SSL_ERROR_SYSCALL:
            if (ERR_peek_error() == 0 && errno == 0) return Io::Closed;  // EOF without close_notify
            break;
        default:
            break;
    }
    // Record why, for logs and tests. Allocation here is fine: this
    // connection is about to be torn down.
    error_ = what;
    const long verify = SSL_get_verify_result(ssl_);
    if (verify != X509_V_OK) {
        error_ += ": certificate verify failed (";
        error_ += X509_verify_cert_error_string(verify);
        error_ += ")";
    }
    const std::string detail = openssl_errors();
    if (!detail.empty()) error_ += ": " + detail;
    else if (errno != 0) error_ += std::string(": ") + std::strerror(errno);
    return Io::Error;
}

Io Session::handshake() noexcept {
    ERR_clear_error();
    errno = 0;
    const int rc = SSL_do_handshake(ssl_);
    return rc == 1 ? Io::Ok : classify(rc, "TLS handshake failed");
}

Io Session::write(const std::uint8_t* data, std::size_t len, std::size_t& written) noexcept {
    written = 0;
    ERR_clear_error();
    errno = 0;
    const int rc = SSL_write_ex(ssl_, data, len, &written);
    return rc == 1 ? Io::Ok : classify(rc, "TLS write failed");
}

Io Session::read(std::uint8_t* buf, std::size_t cap, std::size_t& got) noexcept {
    got = 0;
    ERR_clear_error();
    errno = 0;
    const int rc = SSL_read_ex(ssl_, buf, cap, &got);
    return rc == 1 ? Io::Ok : classify(rc, "TLS read failed");
}

void Session::shutdown() noexcept {
    if (ssl_ == nullptr) return;
    ERR_clear_error();
    SSL_shutdown(ssl_);  // queues close_notify; non-blocking, so best effort
    ERR_clear_error();
}

int Session::peer_device_id() const noexcept {
    return ssl_ != nullptr ? device_id_from_x509(SSL_get0_peer_certificate(ssl_)) : -1;
}

std::string Session::describe() const {
    if (ssl_ == nullptr) return "";
    return std::string(SSL_get_version(ssl_)) + " " + SSL_get_cipher_name(ssl_);
}

int device_id_from_cert_file(const std::string& path, std::string* err) {
    std::FILE* f = std::fopen(path.c_str(), "r");
    if (f == nullptr) {
        if (err) *err = "cannot open " + path + ": " + std::strerror(errno);
        return -1;
    }
    X509* cert = PEM_read_X509(f, nullptr, nullptr, nullptr);
    std::fclose(f);
    if (cert == nullptr) {
        if (err) *err = "no PEM certificate in " + path;
        return -1;
    }
    const int id = device_id_from_x509(cert);
    X509_free(cert);
    if (id < 0 && err) *err = std::string("certificate CN is not of the form ") + kDeviceCnPrefix + "<0-65535>";
    return id;
}

}  // namespace etg::tls

#else  // built without TLS: every entry point reports that

namespace etg::tls {

namespace {
constexpr const char* kNoTls = "this build has no TLS support (configure with -DETG_TLS=ON and OpenSSL 3)";
}

bool available() noexcept { return false; }

std::shared_ptr<const Context> Context::create(Role, const Files&, std::string* err) {
    if (err) *err = kNoTls;
    return nullptr;
}
Context::~Context() = default;

Session Session::client(const Context&, int, const std::string&, std::string* err) {
    if (err) *err = kNoTls;
    return {};
}
Session Session::server(const Context&, int, std::string* err) {
    if (err) *err = kNoTls;
    return {};
}
Session::~Session() = default;
Session::Session(Session&& other) noexcept : ssl_(other.ssl_), error_(std::move(other.error_)) { other.ssl_ = nullptr; }
Session& Session::operator=(Session&& other) noexcept {
    ssl_ = other.ssl_;
    other.ssl_ = nullptr;
    return *this;
}
void Session::reset() noexcept { ssl_ = nullptr; }
Io Session::handshake() noexcept { return Io::Error; }
Io Session::write(const std::uint8_t*, std::size_t, std::size_t& written) noexcept {
    written = 0;
    return Io::Error;
}
Io Session::read(std::uint8_t*, std::size_t, std::size_t& got) noexcept {
    got = 0;
    return Io::Error;
}
void Session::shutdown() noexcept {}
int Session::peer_device_id() const noexcept { return -1; }
std::string Session::describe() const { return ""; }
Io Session::classify(int, const char*) noexcept { return Io::Error; }

int device_id_from_cert_file(const std::string&, std::string* err) {
    if (err) *err = kNoTls;
    return -1;
}

}  // namespace etg::tls

#endif
