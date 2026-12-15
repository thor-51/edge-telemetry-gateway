#pragma once

#include <chrono>
#include <cstdint>

namespace etg {

// Monotonic microseconds. On Linux steady_clock is CLOCK_MONOTONIC, which is
// shared by all processes on a host, so a collector on the same machine can
// compute end-to-end latency from the record timestamp.
inline std::uint64_t now_us() noexcept {
    using namespace std::chrono;
    return static_cast<std::uint64_t>(
        duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

}  // namespace etg
