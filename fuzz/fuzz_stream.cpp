// Fuzz target: StreamDecoder (the TCP path) on arbitrary bytes, fed in
// chunk sizes chosen by the fuzzer.
//
// Invariant: byte accounting is exact. Every byte fed in ends up in exactly
// one place - inside a delivered frame, skipped during resync, or still
// buffered - and the buffer never exceeds its fixed capacity.
#include <cstdint>
#include <cstdlib>

#include "etg/protocol.hpp"

using namespace etg::proto;

static void check(bool ok) {
    if (!ok) std::abort();
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 1) return 0;
    // The first byte picks the chunk size (1-256), the rest is the stream.
    const std::size_t chunk = static_cast<std::size_t>(data[0]) + 1;
    data += 1;
    size -= 1;

    static StreamDecoder dec;
    static DecodedFrame frame;
    dec = StreamDecoder{};
    std::uint64_t fed = 0, in_frames = 0;

    for (std::size_t off = 0; off < size;) {
        const std::size_t want = size - off < chunk ? size - off : chunk;
        const std::size_t took = dec.feed(data + off, want);
        fed += took;
        off += took;
        while (dec.next(frame) == DecodeStatus::Ok) {
            check(frame.header.record_count <= kMaxRecords);
            check(frame.frame_size == frame_size_for(frame.header.record_count));
            in_frames += frame.frame_size;
        }
        check(dec.buffered() <= StreamDecoder::kBufferSize);
        if (took == 0) check(dec.buffered() == StreamDecoder::kBufferSize);  // only stalls when full
        if (took == 0) return 0;  // a full buffer with no frame: nothing more can be learned
    }
    check(fed == in_frames + dec.bytes_skipped() + dec.buffered());
    return 0;
}
