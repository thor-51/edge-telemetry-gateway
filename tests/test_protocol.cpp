#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

#include "etg/crc32.hpp"
#include "etg/protocol.hpp"
#include "etg/sensor.hpp"

namespace {

using namespace etg::proto;

std::vector<Reading> make_readings(std::size_t n, std::uint64_t seed = 1) {
    etg::SensorBank bank(6, seed);
    std::vector<Reading> v;
    for (std::size_t i = 0; i < n; ++i) v.push_back(bank.next(1'000'000 + i * 100));
    return v;
}

std::vector<std::uint8_t> encode(std::uint32_t seq, const std::vector<Reading>& recs,
                                 FrameType type = FrameType::Data) {
    FrameHeader h;
    h.type = type;
    h.device_id = 7;
    h.session_id = 0xBEEF;
    h.seq = seq;
    std::vector<std::uint8_t> out(kMaxFrameSize);
    const std::size_t n = encode_frame(h, recs.data(), recs.size(), out.data(), out.size());
    out.resize(n);
    return out;
}

void expect_same(const Reading& a, const Reading& b) {
    EXPECT_EQ(a.timestamp_us, b.timestamp_us);
    EXPECT_EQ(a.sensor_id, b.sensor_id);
    EXPECT_EQ(a.kind, b.kind);
    EXPECT_EQ(std::memcmp(&a.value, &b.value, sizeof(float)), 0);  // bit-exact
}

TEST(Protocol, FrameSizeMatchesLayout) {
    EXPECT_EQ(frame_size_for(0), 20u);
    EXPECT_EQ(frame_size_for(1), 36u);
    EXPECT_EQ(frame_size_for(kMaxRecords), kMaxFrameSize);
    EXPECT_EQ(kMaxFrameSize, 1044u);
}

TEST(Protocol, HeaderBytesAreLittleEndian) {
    const auto f = encode(0x01020304, make_readings(1));
    ASSERT_EQ(f.size(), 36u);
    EXPECT_EQ(f[0], 0x54);  // 'T'
    EXPECT_EQ(f[1], 0x47);  // 'G'
    EXPECT_EQ(f[2], kVersion);
    EXPECT_EQ(f[3], 1);     // DATA
    EXPECT_EQ(f[4], 7);  EXPECT_EQ(f[5], 0);     // device_id
    EXPECT_EQ(f[6], 0xEF); EXPECT_EQ(f[7], 0xBE); // session_id
    EXPECT_EQ(f[8], 0x04); EXPECT_EQ(f[11], 0x01); // seq
    EXPECT_EQ(f[12], 1);  EXPECT_EQ(f[14], 16);  // count, payload_len
    const std::uint32_t crc = etg::crc32(f.data(), f.size() - 4);
    EXPECT_EQ(f[32], crc & 0xFF);
    EXPECT_EQ(f[35], crc >> 24);
}

TEST(Protocol, RoundTripAllBatchSizes) {
    auto out = std::make_unique<DecodedFrame>();
    for (std::size_t n = 0; n <= kMaxRecords; ++n) {
        const auto recs = make_readings(n, n + 1);
        const auto f = encode(static_cast<std::uint32_t>(n), recs);
        ASSERT_EQ(f.size(), frame_size_for(n));
        ASSERT_EQ(decode_frame(f.data(), f.size(), *out), DecodeStatus::Ok) << "n=" << n;
        EXPECT_EQ(out->frame_size, f.size());
        EXPECT_EQ(out->header.device_id, 7);
        EXPECT_EQ(out->header.session_id, 0xBEEF);
        EXPECT_EQ(out->header.seq, n);
        ASSERT_EQ(out->header.record_count, n);
        for (std::size_t i = 0; i < n; ++i) expect_same(out->records[i], recs[i]);
    }
}

TEST(Protocol, HeartbeatHasNoPayload) {
    const auto f = encode(5, {}, FrameType::Heartbeat);
    auto out = std::make_unique<DecodedFrame>();
    ASSERT_EQ(decode_frame(f.data(), f.size(), *out), DecodeStatus::Ok);
    EXPECT_EQ(out->header.type, FrameType::Heartbeat);
    EXPECT_EQ(out->header.record_count, 0);
}

TEST(Protocol, AckFrameRoundTrips) {
    const auto f = encode(1234, {}, FrameType::Ack);
    ASSERT_EQ(f.size(), frame_size_for(0));
    auto out = std::make_unique<DecodedFrame>();
    ASSERT_EQ(decode_frame(f.data(), f.size(), *out), DecodeStatus::Ok);
    EXPECT_EQ(out->header.type, FrameType::Ack);
    EXPECT_EQ(out->header.seq, 1234u);
    EXPECT_EQ(out->header.session_id, 0xBEEF);
}

TEST(Protocol, NackFrameRoundTrips) {
    const auto f = encode(77, {}, FrameType::Nack);
    auto out = std::make_unique<DecodedFrame>();
    ASSERT_EQ(decode_frame(f.data(), f.size(), *out), DecodeStatus::Ok);
    EXPECT_EQ(out->header.type, FrameType::Nack);
    EXPECT_EQ(out->header.seq, 77u);
}

TEST(Protocol, SeqBeforeHandlesWrapAround) {
    EXPECT_TRUE(seq_before(1, 2));
    EXPECT_FALSE(seq_before(2, 2));
    EXPECT_FALSE(seq_before(3, 2));
    EXPECT_TRUE(seq_before(0xFFFFFFFEu, 1));   // just before the wrap
    EXPECT_FALSE(seq_before(1, 0xFFFFFFFEu));
}

TEST(Protocol, EncodeRejectsTooManyRecordsOrSmallBuffer) {
    const auto recs = make_readings(kMaxRecords + 1);
    std::array<std::uint8_t, kMaxFrameSize + 64> buf{};
    FrameHeader h;
    EXPECT_EQ(encode_frame(h, recs.data(), recs.size(), buf.data(), buf.size()), 0u);
    EXPECT_EQ(encode_frame(h, recs.data(), 2, buf.data(), frame_size_for(2) - 1), 0u);
    EXPECT_EQ(encode_frame(h, recs.data(), 2, buf.data(), frame_size_for(2)), frame_size_for(2));
}

TEST(Protocol, EveryTruncationNeedsMore) {
    const auto f = encode(1, make_readings(3));
    auto out = std::make_unique<DecodedFrame>();
    for (std::size_t len = 0; len < f.size(); ++len) {
        EXPECT_EQ(decode_frame(f.data(), len, *out), DecodeStatus::NeedMore) << "len=" << len;
    }
}

TEST(Protocol, EverySingleBitFlipIsRejected) {
    // Exhaustive: flip each of the 36*8 bits. The frame must never decode as
    // valid, whichever check catches it.
    const auto good = encode(42, make_readings(1));
    auto out = std::make_unique<DecodedFrame>();
    std::size_t rejected = 0;
    for (std::size_t byte = 0; byte < good.size(); ++byte) {
        for (int bit = 0; bit < 8; ++bit) {
            auto bad = good;
            bad[byte] ^= static_cast<std::uint8_t>(1u << bit);
            const DecodeStatus st = decode_frame(bad.data(), bad.size(), *out);
            EXPECT_NE(st, DecodeStatus::Ok) << "byte " << byte << " bit " << bit;
            if (st != DecodeStatus::Ok) ++rejected;
        }
    }
    EXPECT_EQ(rejected, good.size() * 8);
}

TEST(Protocol, SpecificHeaderErrors) {
    const auto good = encode(1, make_readings(2));
    auto out = std::make_unique<DecodedFrame>();

    auto bad = good; bad[0] = 0x00;
    EXPECT_EQ(decode_frame(bad.data(), bad.size(), *out), DecodeStatus::BadMagic);
    bad = good; bad[2] = 9;
    EXPECT_EQ(decode_frame(bad.data(), bad.size(), *out), DecodeStatus::BadVersion);
    bad = good; bad[3] = 7;  // 1-4 are valid types
    EXPECT_EQ(decode_frame(bad.data(), bad.size(), *out), DecodeStatus::BadType);
    bad = good; bad[14] = 17;  // payload_len != count * 16
    EXPECT_EQ(decode_frame(bad.data(), bad.size(), *out), DecodeStatus::BadLength);
    bad = good; bad[12] = 200; bad[13] = 0; bad[14] = 0x80; bad[15] = 0x0C;  // 200 records > max
    EXPECT_EQ(decode_frame(bad.data(), bad.size(), *out), DecodeStatus::BadLength);
    bad = good; bad[20] ^= 0x01;  // payload byte
    EXPECT_EQ(decode_frame(bad.data(), bad.size(), *out), DecodeStatus::BadCrc);
}

// ---- stream decoder ---------------------------------------------------------

std::vector<std::uint8_t> make_stream(std::uint32_t frames, std::vector<std::size_t>* sizes = nullptr) {
    std::vector<std::uint8_t> s;
    for (std::uint32_t i = 0; i < frames; ++i) {
        const auto f = encode(i, make_readings(1 + (i * 7) % kMaxRecords, i + 1));
        if (sizes) sizes->push_back(f.size());
        s.insert(s.end(), f.begin(), f.end());
    }
    return s;
}

// Feeds `stream` in chunks of `chunk` bytes and returns the seqs decoded.
std::vector<std::uint32_t> feed_all(StreamDecoder& dec, const std::vector<std::uint8_t>& stream, std::size_t chunk) {
    std::vector<std::uint32_t> seqs;
    auto out = std::make_unique<DecodedFrame>();
    std::size_t off = 0;
    while (off < stream.size()) {
        const std::size_t want = std::min(chunk, stream.size() - off);
        std::size_t taken = 0;
        while (taken < want) {
            taken += dec.feed(stream.data() + off + taken, want - taken);
            while (dec.next(*out) == DecodeStatus::Ok) seqs.push_back(out->header.seq);
        }
        off += want;
    }
    return seqs;
}

TEST(StreamDecoder, ReassemblesFramesForAnyChunkSize) {
    const auto stream = make_stream(50);
    for (std::size_t chunk : {1u, 2u, 3u, 7u, 16u, 19u, 100u, 1044u, 5000u, 100000u}) {
        StreamDecoder dec;
        const auto seqs = feed_all(dec, stream, chunk);
        ASSERT_EQ(seqs.size(), 50u) << "chunk=" << chunk;
        for (std::uint32_t i = 0; i < 50; ++i) EXPECT_EQ(seqs[i], i);
        EXPECT_EQ(dec.crc_errors(), 0u);
        EXPECT_EQ(dec.bytes_skipped(), 0u);
        EXPECT_EQ(dec.buffered(), 0u);
    }
}

TEST(StreamDecoder, SkipsLeadingGarbage) {
    std::vector<std::uint8_t> stream = {0x00, 0xFF, 0x54, 0x00, 0x13, 0x37};
    const auto frames = make_stream(3);
    stream.insert(stream.end(), frames.begin(), frames.end());
    StreamDecoder dec;
    const auto seqs = feed_all(dec, stream, 5);
    EXPECT_EQ(seqs, (std::vector<std::uint32_t>{0, 1, 2}));
    EXPECT_EQ(dec.bytes_skipped(), 6u);
}

TEST(StreamDecoder, ResyncsAfterCorruptFrame) {
    std::vector<std::size_t> sizes;
    auto stream = make_stream(5, &sizes);
    // Corrupt a payload byte of frame 2.
    const std::size_t frame2 = sizes[0] + sizes[1];
    stream[frame2 + kHeaderSize + 3] ^= 0x40;
    StreamDecoder dec;
    const auto seqs = feed_all(dec, stream, 64);
    EXPECT_EQ(seqs, (std::vector<std::uint32_t>{0, 1, 3, 4}));
    EXPECT_GE(dec.crc_errors(), 1u);
}

TEST(StreamDecoder, FakeHeaderAtEndOfStreamDoesNotHideRealFrames) {
    // A corrupt frame can leave bytes that look like a valid header claiming
    // a long payload. If the stream ends inside that claimed length, the real
    // frames sitting there must still be delivered without more input.
    std::vector<std::uint8_t> stream = make_stream(2);
    const std::uint8_t fake[16] = {0x54, 0x47, kVersion, 1, 0, 0, 0, 0,
                                   0, 0, 0, 0, 64, 0, 0x00, 0x04};  // 64 records, 1024 bytes
    stream.insert(stream.end(), fake, fake + sizeof fake);
    std::vector<std::uint32_t> want = {0, 1};
    for (std::uint32_t i = 0; i < 3; ++i) {
        const auto f = encode(100 + i, make_readings(4, i + 7));  // 84 bytes each
        stream.insert(stream.end(), f.begin(), f.end());
        want.push_back(100 + i);
    }
    ASSERT_LT(stream.size() - frame_size_for(4) * 3 - 16, stream.size());
    StreamDecoder dec;
    EXPECT_EQ(feed_all(dec, stream, 4096), want);
    EXPECT_EQ(dec.buffered(), 0u);
}

TEST(StreamDecoder, SurvivesRandomNoiseWithoutFalseFrames) {
    // Pure noise must not crash, overflow, or decode as a valid frame.
    etg::XorShift64 rng(12345);
    std::vector<std::uint8_t> noise(200000);
    for (auto& b : noise) b = static_cast<std::uint8_t>(rng.next());
    // Sprinkle magic bytes to exercise the header paths.
    for (std::size_t i = 0; i + 1 < noise.size(); i += 97) { noise[i] = 0x54; noise[i + 1] = 0x47; }
    StreamDecoder dec;
    const auto seqs = feed_all(dec, noise, 4096);
    EXPECT_TRUE(seqs.empty());
}

TEST(StreamDecoder, NoiseThenValidFramesStillDecode) {
    etg::XorShift64 rng(99);
    std::vector<std::uint8_t> stream(5000);
    for (auto& b : stream) b = static_cast<std::uint8_t>(rng.next());
    const auto frames = make_stream(10);
    stream.insert(stream.end(), frames.begin(), frames.end());
    StreamDecoder dec;
    const auto seqs = feed_all(dec, stream, 333);
    // A fake header in the noise can make the decoder wait for a "frame" that
    // overlaps the real stream. On the CRC failure it only drops one byte and
    // rescans, so every real frame is still found.
    std::vector<std::uint32_t> want(10);
    for (std::uint32_t i = 0; i < 10; ++i) want[i] = i;
    EXPECT_EQ(seqs, want);
}

}  // namespace

// ---- Simulated sensors ----------------------------------------------------------

TEST(Sensors, DevicesDifferButAGivenSeedRepeatsExactly) {
    // Gateways seed their sensors per device. Two devices must not produce
    // the same curves (on a dashboard they'd sit exactly on top of each
    // other), while the same seed must give the same readings every run.
    auto temperatures = [](std::uint64_t seed) {
        etg::SensorBank bank(6, seed);
        std::vector<float> out;
        for (std::uint64_t t = 0; t < 600; ++t) {
            const etg::proto::Reading r = bank.next(t * 100'000);  // 10 readings a second for 60 s
            if (r.kind == etg::proto::SensorKind::Temperature) out.push_back(r.value);
        }
        return out;
    };
    const auto device1 = temperatures(0x5EED0000ull + 1);
    const auto device2 = temperatures(0x5EED0000ull + 2);
    EXPECT_EQ(device1, temperatures(0x5EED0000ull + 1)) << "same seed, same readings";

    double max_gap = 0;
    for (std::size_t i = 0; i < device1.size(); ++i) {
        max_gap = std::max(max_gap, static_cast<double>(std::abs(device1[i] - device2[i])));
        EXPECT_GT(device1[i], 15.0f);
        EXPECT_LT(device1[i], 35.0f);
    }
    EXPECT_GT(max_gap, 1.0) << "devices 1 and 2 report near-identical temperatures";
}
