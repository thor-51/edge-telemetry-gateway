#include "etg/udp_auth.hpp"

#include <sys/stat.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <fstream>
#include <sstream>

#include "etg/protocol.hpp"

#if ETG_HAVE_TLS
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#endif

namespace etg::udp_auth {

namespace {

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

std::uint64_t wall_clock_ms() noexcept {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

const char* to_string(Verdict v) noexcept {
    switch (v) {
        case Verdict::Ok: return "ok";
        case Verdict::Malformed: return "malformed";
        case Verdict::UnknownDevice: return "unknown device";
        case Verdict::BadTag: return "bad tag";
        case Verdict::Stale: return "stale";
        case Verdict::Future: return "from the future";
    }
    return "?";
}

bool load_keys(const std::string& path, std::map<std::uint16_t, Key>& out, std::string* err) {
    auto fail = [&](const std::string& why) {
        if (err) *err = path + ": " + why;
        return false;
    };
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return fail(std::strerror(errno));
    if ((st.st_mode & 077) != 0) return fail("readable or writable by other users; run chmod 600 on it");

    std::ifstream in(path);
    if (!in) return fail("cannot open");
    std::string line;
    int lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        const auto hash = line.find('#');
        if (hash != std::string::npos) line.erase(hash);
        std::istringstream fields(line);
        std::string id_text, hex, extra;
        if (!(fields >> id_text)) continue;  // blank or comment
        const std::string where = "line " + std::to_string(lineno) + ": ";
        if (!(fields >> hex) || (fields >> extra)) return fail(where + "expected \"<device id> <64 hex digits>\"");
        char* end = nullptr;
        const unsigned long id = std::strtoul(id_text.c_str(), &end, 10);
        if (*end != '\0' || id > 0xFFFF || id_text[0] == '-') return fail(where + "device id must be 0-65535");
        if (hex.size() != 2 * kKeySize) return fail(where + "key must be 64 hex digits (32 bytes)");
        Key key{};
        for (std::size_t i = 0; i < kKeySize; ++i) {
            const int hi = hex_value(hex[2 * i]), lo = hex_value(hex[2 * i + 1]);
            if (hi < 0 || lo < 0) return fail(where + "key is not hex");
            key[i] = static_cast<std::uint8_t>(hi << 4 | lo);
        }
        if (!out.emplace(static_cast<std::uint16_t>(id), key).second) {
            return fail(where + "device " + std::to_string(id) + " appears twice");
        }
    }
    if (out.empty()) return fail("no keys");
    return true;
}

#if ETG_HAVE_TLS

bool available() noexcept { return true; }

namespace {
// Domain separation: these keys only ever authenticate etg UDP frames of
// this format, never anything else that might be HMACed with them.
constexpr char kLabel[] = "etg-udp-v1";
constexpr std::size_t kLabelLen = sizeof kLabel - 1;
constexpr std::size_t kDeviceIdOffset = 4;  // u16 LE in the frame header

void put_u64(std::uint8_t* p, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<std::uint8_t>(v >> (8 * i));
}
std::uint64_t get_u64(const std::uint8_t* p) {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
}  // namespace

// HMAC-SHA256 through OpenSSL's EVP_MAC API, keyed once. Re-initialising
// with a null key reuses it, which is the cheapest way through this API
// (on OpenSSL 3.0 it still allocates twice per message; measured).
class Mac {
public:
    explicit Mac(const Key& key) {
        mac_ = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
        ctx_ = mac_ != nullptr ? EVP_MAC_CTX_new(mac_) : nullptr;
        char digest[] = "SHA256";
        OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
                               OSSL_PARAM_construct_end()};
        ok_ = ctx_ != nullptr && EVP_MAC_init(ctx_, key.data(), key.size(), params) == 1;
    }
    ~Mac() {
        EVP_MAC_CTX_free(ctx_);
        EVP_MAC_free(mac_);
    }
    Mac(const Mac&) = delete;
    Mac& operator=(const Mac&) = delete;

    // tag over label | data (data includes the timestamp)
    bool tag(const std::uint8_t* data, std::size_t len, std::uint8_t out[kTagSize]) noexcept {
        if (!ok_) return false;
        std::uint8_t full[32];
        std::size_t full_len = 0;
        if (EVP_MAC_init(ctx_, nullptr, 0, nullptr) != 1 ||
            EVP_MAC_update(ctx_, reinterpret_cast<const std::uint8_t*>(kLabel), kLabelLen) != 1 ||
            EVP_MAC_update(ctx_, data, len) != 1 || EVP_MAC_final(ctx_, full, &full_len, sizeof full) != 1 ||
            full_len != sizeof full) {
            return false;
        }
        std::memcpy(out, full, kTagSize);
        return true;
    }

private:
    EVP_MAC* mac_ = nullptr;
    EVP_MAC_CTX* ctx_ = nullptr;
    bool ok_ = false;
};

Signer::Signer(const Key& key) : mac_(std::make_unique<Mac>(key)) {}
Signer::~Signer() = default;

std::size_t Signer::seal(std::uint8_t* buf, std::size_t frame_len, std::size_t cap, std::uint64_t now_ms) noexcept {
    if (frame_len + kTrailerSize > cap) return 0;
    put_u64(buf + frame_len, now_ms);
    if (!mac_->tag(buf, frame_len + 8, buf + frame_len + 8)) return 0;
    return frame_len + kTrailerSize;
}

Verifier::Verifier(const std::map<std::uint16_t, Key>& keys, VerifierConfig cfg) : cfg_(cfg) {
    for (const auto& [id, key] : keys) macs_.emplace(id, std::make_unique<Mac>(key));
}
Verifier::~Verifier() = default;

Verdict Verifier::verify(const std::uint8_t* data, std::size_t len, std::uint64_t now_ms,
                         std::size_t& frame_len) noexcept {
    frame_len = 0;
    if (len < proto::kHeaderSize + kTrailerSize) return Verdict::Malformed;
    // The device id is read before the tag is checked, but only to choose
    // the key: if it was altered, the tag won't verify under that key.
    const auto device = static_cast<std::uint16_t>(data[kDeviceIdOffset] | data[kDeviceIdOffset + 1] << 8);
    const auto it = macs_.find(device);
    if (it == macs_.end()) return Verdict::UnknownDevice;

    const std::size_t signed_len = len - kTagSize;  // frame + timestamp
    std::uint8_t expected[kTagSize];
    if (!it->second->tag(data, signed_len, expected)) return Verdict::BadTag;
    // Constant time, so the comparison doesn't leak how much of a forged
    // tag was right.
    if (CRYPTO_memcmp(expected, data + signed_len, kTagSize) != 0) return Verdict::BadTag;

    // Authentic from here on, so the timestamp can be trusted.
    const std::uint64_t ts = get_u64(data + signed_len - 8);
    if (ts > now_ms + cfg_.max_skew_ms) return Verdict::Future;
    if (ts + cfg_.max_age_ms < now_ms) return Verdict::Stale;
    if (ts + cfg_.max_skew_ms < cfg_.not_before_ms) return Verdict::Stale;
    frame_len = signed_len - 8;
    return Verdict::Ok;
}

#else  // built without OpenSSL

bool available() noexcept { return false; }

class Mac {};
Signer::Signer(const Key&) {}
Signer::~Signer() = default;
std::size_t Signer::seal(std::uint8_t*, std::size_t, std::size_t, std::uint64_t) noexcept { return 0; }
Verifier::Verifier(const std::map<std::uint16_t, Key>&, VerifierConfig cfg) : cfg_(cfg) {}
Verifier::~Verifier() = default;
Verdict Verifier::verify(const std::uint8_t*, std::size_t, std::uint64_t, std::size_t& frame_len) noexcept {
    frame_len = 0;
    return Verdict::BadTag;
}

#endif

}  // namespace etg::udp_auth
