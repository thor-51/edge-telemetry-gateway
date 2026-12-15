// Producer/consumer throughput: lock-free SPSC ring vs mutex ring.
// Moves N 16-byte Readings from one thread to another and reports the median
// of several runs in millions of items per second.
//
//   bench_ring [items_per_run] [runs]
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <thread>
#include <vector>

#include "etg/protocol.hpp"
#include "etg/ring_buffer.hpp"

namespace {

using etg::proto::Reading;
constexpr std::size_t kCap = 8192;

template <typename Ring>
double run_once(std::uint64_t n, bool bulk) {
    auto ring = std::make_unique<Ring>();
    const auto t0 = std::chrono::steady_clock::now();
    std::thread producer([&] {
        Reading r{};
        for (std::uint64_t i = 0; i < n; ++i) {
            r.timestamp_us = i;
            while (!ring->try_push(r)) std::this_thread::yield();
        }
    });
    std::uint64_t got = 0, checksum = 0;
    Reading buf[64];
    while (got < n) {
        if (bulk) {
            const std::size_t k = ring->pop_bulk(buf, 64);
            if (k == 0) { std::this_thread::yield(); continue; }
            for (std::size_t j = 0; j < k; ++j) checksum += buf[j].timestamp_us;
            got += k;
        } else {
            Reading r;
            if (!ring->try_pop(r)) { std::this_thread::yield(); continue; }
            checksum += r.timestamp_us;
            ++got;
        }
    }
    producer.join();
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    if (checksum != n * (n - 1) / 2) {
        std::fprintf(stderr, "checksum mismatch\n");
        std::exit(1);
    }
    return static_cast<double>(n) / secs / 1e6;
}

template <typename Ring>
double median_of(int runs, std::uint64_t n, bool bulk) {
    std::vector<double> r;
    for (int i = 0; i < runs; ++i) r.push_back(run_once<Ring>(n, bulk));
    std::sort(r.begin(), r.end());
    return r[r.size() / 2];
}

}  // namespace

int main(int argc, char** argv) {
    const std::uint64_t n = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 20'000'000ull;
    const int runs = argc > 2 ? std::atoi(argv[2]) : 5;
    std::printf("items/run=%llu runs=%d capacity=%zu item=%zuB hw_threads=%u\n",
                static_cast<unsigned long long>(n), runs, kCap, sizeof(Reading),
                std::thread::hardware_concurrency());
    std::printf("%-28s %10s\n", "variant", "Mitems/s");
    std::printf("%-28s %10.1f\n", "spsc lock-free, single pop",
                median_of<etg::SpscRingBuffer<Reading, kCap>>(runs, n, false));
    std::printf("%-28s %10.1f\n", "spsc lock-free, bulk pop",
                median_of<etg::SpscRingBuffer<Reading, kCap>>(runs, n, true));
    std::printf("%-28s %10.1f\n", "mutex, single pop",
                median_of<etg::MutexRingBuffer<Reading, kCap>>(runs, n, false));
    std::printf("%-28s %10.1f\n", "mutex, bulk pop",
                median_of<etg::MutexRingBuffer<Reading, kCap>>(runs, n, true));
    return 0;
}
