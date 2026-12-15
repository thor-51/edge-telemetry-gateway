// CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320) - the same CRC used by
// Ethernet, zlib and PNG, so frames can be checked with Python's zlib.crc32.
// The 256-entry lookup table is built at compile time.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace etg {

namespace detail {
constexpr std::array<std::uint32_t, 256> make_crc32_table() {
    std::array<std::uint32_t, 256> table{};
    for (std::uint32_t i = 0; i < 256; ++i) {
        std::uint32_t c = i;
        for (int bit = 0; bit < 8; ++bit) {
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        table[i] = c;
    }
    return table;
}
inline constexpr std::array<std::uint32_t, 256> kCrc32Table = make_crc32_table();
}  // namespace detail

// Incremental form: start with state = kCrc32Init, feed chunks, then
// finalize with crc32_finalize(state).
inline constexpr std::uint32_t kCrc32Init = 0xFFFFFFFFu;

constexpr std::uint32_t crc32_update(std::uint32_t state, const std::uint8_t* data,
                                     std::size_t len) noexcept {
    for (std::size_t i = 0; i < len; ++i) {
        state = detail::kCrc32Table[(state ^ data[i]) & 0xFFu] ^ (state >> 8);
    }
    return state;
}

constexpr std::uint32_t crc32_finalize(std::uint32_t state) noexcept { return ~state; }

constexpr std::uint32_t crc32(const std::uint8_t* data, std::size_t len) noexcept {
    return crc32_finalize(crc32_update(kCrc32Init, data, len));
}

// Compile-time check against the standard check value.
namespace detail {
inline constexpr std::uint8_t kCheckInput[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
static_assert(crc32(kCheckInput, sizeof(kCheckInput)) == 0xCBF43926u, "CRC-32 check value");
}  // namespace detail

}  // namespace etg
