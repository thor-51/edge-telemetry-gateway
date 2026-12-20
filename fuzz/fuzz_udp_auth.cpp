// Fuzz target: authenticated UDP datagrams.
//
// 1. Verifier::verify() on arbitrary bytes: no crash, no ASan/UBSan report,
//    and anything it accepts is self-consistent.
// 2. Seal arbitrary bytes as a frame, then change one byte (chosen by the
//    input) or cut the datagram short: it must never verify again.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

#include "etg/protocol.hpp"
#include "etg/udp_auth.hpp"

using namespace etg::udp_auth;

namespace {

void check(bool ok) {
    if (!ok) std::abort();  // libFuzzer reports the input that got here
}

constexpr std::uint64_t kNow = 1'800'000'000'000;  // fixed clock: runs are reproducible

Key fixed_key(std::uint8_t offset) {
    Key k{};
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = static_cast<std::uint8_t>(i + offset);
    return k;
}

Verifier& verifier() {
    static const std::map<std::uint16_t, Key> keys{{1, fixed_key(0)}, {2, fixed_key(100)}};
    static Verifier v(keys, VerifierConfig{30'000, 5'000, kNow - 60'000});
    return v;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // 1. Arbitrary datagram. The seed corpus holds correctly signed ones
    //    (fuzz/make_corpus.py signs them with the same key and clock), so the
    //    fuzzer also explores the paths after a tag matches.
    std::size_t frame_len = 0;
    if (verifier().verify(data, size, kNow, frame_len) == Verdict::Ok) {
        check(frame_len + kTrailerSize == size);
        check(frame_len >= etg::proto::kHeaderSize);
    }

    // 2. Seal, then damage.
    if (size < 2) return 0;
    const std::uint8_t selector = data[0];
    std::vector<std::uint8_t> buf(data + 1, data + size);
    if (buf.size() < etg::proto::kHeaderSize) buf.resize(etg::proto::kHeaderSize, 0);
    buf[4] = 1;  // device 1, whose key the verifier has
    buf[5] = 0;
    const std::size_t body = buf.size();
    buf.resize(body + kTrailerSize);
    static Signer signer(fixed_key(0));
    check(signer.seal(buf.data(), body, buf.size(), kNow) == buf.size());
    check(verifier().verify(buf.data(), buf.size(), kNow, frame_len) == Verdict::Ok);
    check(frame_len == body);

    auto damaged = buf;
    const std::size_t pos = (static_cast<std::size_t>(selector) * 131 + size) % damaged.size();
    damaged[pos] ^= static_cast<std::uint8_t>(selector | 1);  // never a no-op
    check(verifier().verify(damaged.data(), damaged.size(), kNow, frame_len) != Verdict::Ok);

    // Cut into the trailer (1 to 23 bytes). Cutting the whole trailer is
    // not checked: if the input was itself a signed datagram (the fuzzer
    // splices the seeds), what's left is that datagram, which is valid. The
    // fuzzer found exactly that case in this harness's first version.
    const std::size_t cut = 1 + selector % (kTrailerSize - 1);
    check(verifier().verify(buf.data(), buf.size() - cut, kNow, frame_len) != Verdict::Ok);
    return 0;
}
