#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <vector>

#include "etg/crc32.hpp"

namespace {

std::uint32_t crc_of(const char* s) {
    return etg::crc32(reinterpret_cast<const std::uint8_t*>(s), std::strlen(s));
}

TEST(Crc32, KnownVectors) {
    // Same values as Python's zlib.crc32.
    EXPECT_EQ(crc_of(""), 0x00000000u);
    EXPECT_EQ(crc_of("a"), 0xE8B7BE43u);
    EXPECT_EQ(crc_of("123456789"), 0xCBF43926u);
    EXPECT_EQ(crc_of("The quick brown fox jumps over the lazy dog"), 0x414FA339u);
}

TEST(Crc32, IncrementalMatchesOneShot) {
    std::vector<std::uint8_t> data(1000);
    for (std::size_t i = 0; i < data.size(); ++i) data[i] = static_cast<std::uint8_t>(i * 31 + 7);
    const std::uint32_t whole = etg::crc32(data.data(), data.size());
    for (std::size_t split : {0u, 1u, 17u, 500u, 999u, 1000u}) {
        std::uint32_t st = etg::kCrc32Init;
        st = etg::crc32_update(st, data.data(), split);
        st = etg::crc32_update(st, data.data() + split, data.size() - split);
        EXPECT_EQ(etg::crc32_finalize(st), whole) << "split=" << split;
    }
}

TEST(Crc32, DetectsEverySingleBitFlip) {
    std::vector<std::uint8_t> data(64);
    for (std::size_t i = 0; i < data.size(); ++i) data[i] = static_cast<std::uint8_t>(i);
    const std::uint32_t good = etg::crc32(data.data(), data.size());
    for (std::size_t byte = 0; byte < data.size(); ++byte) {
        for (int bit = 0; bit < 8; ++bit) {
            data[byte] ^= static_cast<std::uint8_t>(1u << bit);
            EXPECT_NE(etg::crc32(data.data(), data.size()), good);
            data[byte] ^= static_cast<std::uint8_t>(1u << bit);
        }
    }
}

}  // namespace
