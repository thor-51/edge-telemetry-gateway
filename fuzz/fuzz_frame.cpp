// Fuzz target: decode_frame() on arbitrary bytes.
//
// Beyond "no crash, no ASan/UBSan report", it checks that anything the
// decoder accepts is self-consistent: the reported size matches the record
// count, and re-encoding the decoded frame then decoding it again gives the
// same frame (so a frame can be relayed without changing its meaning).
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "etg/protocol.hpp"

using namespace etg::proto;

static void check(bool ok) {
    if (!ok) std::abort();  // libFuzzer reports the input that got here
}

static bool same_reading(const Reading& a, const Reading& b) {
    return a.timestamp_us == b.timestamp_us && a.sensor_id == b.sensor_id && a.kind == b.kind &&
           std::memcmp(&a.value, &b.value, sizeof(float)) == 0;  // bit-exact, NaN-safe
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static DecodedFrame first, second;
    const DecodeStatus st = decode_frame(data, size, first);
    if (st != DecodeStatus::Ok) return 0;

    const FrameHeader& h = first.header;
    check(h.record_count <= kMaxRecords);
    check(first.frame_size == frame_size_for(h.record_count));
    check(first.frame_size <= size);

    std::vector<std::uint8_t> again(kMaxFrameSize);
    const std::size_t n = encode_frame(h, first.records.data(), h.record_count, again.data(), again.size());
    check(n == first.frame_size);
    check(decode_frame(again.data(), n, second) == DecodeStatus::Ok);
    check(second.header.type == h.type && second.header.device_id == h.device_id &&
          second.header.session_id == h.session_id && second.header.seq == h.seq &&
          second.header.record_count == h.record_count);
    for (std::size_t i = 0; i < h.record_count; ++i) check(same_reading(first.records[i], second.records[i]));
    return 0;
}
