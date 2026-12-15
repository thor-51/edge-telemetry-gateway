// Producer/consumer throughput: lock-free SPSC ring vs mutex ring.
// Moves N 16-byte Readings from one thread to another and reports the median
// (and min-max spread) of several runs in millions of items per second.
//
//   bench_ring [items_per_run] [runs]
//
// When a side finds the ring full/empty it spins briefly with a CPU pause
// hint before yielding. Yielding straight away mostly measures the OS
// scheduler (on macOS a yield can park the thread or move it to an
// efficiency core), not the data structure.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <thread>
#include <vector>

#if defined(__APPLE__)
#include <pthread.h>
#include <sys/qos.h>
#endif

#include "etg/protocol.hpp"
#include "etg/ring_buffer.hpp"

namespace {

using etg::proto::Reading;
constexpr std::size_t kCap = 8192;

inline void cpu_relax() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
    asm volatile("yield" ::: "memory");
#endif
}

// Spin with a pause hint for a while, then give the core away.
class Waiter {
public:
    void wait() noexcept {
        if (++spins_ < 1024) {
            cpu_relax();
        } else {
            spins_ = 0;
            std::this_thread::yield();
        }
    }
    void reset() noexcept { spins_ = 0; }

private:
    int spins_ = 0;
};

// On Apple silicon, ask for performance cores; otherwise the scheduler may
// put one side on an efficiency core and the numbers swing wildly.
void prefer_fast_cores() noexcept {
#if defined(__APPLE__)
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
}

template <typename Ring>
double run_once(std::uint64_t n, bool bulk) {
    auto ring = std::make_unique<Ring>();
    const auto t0 = std::chrono::steady_clock::now();
    std::thread producer([&] {
        prefer_fast_cores();
        Waiter w;
        Reading r{};
        for (std::uint64_t i = 0; i < n; ++i) {
            r.timestamp_us = i;
            while (!ring->try_push(r)) w.wait();
            w.reset();
        }
    });
    std::uint64_t got = 0, checksum = 0;
    Reading buf[64];
    Waiter w;
    while (got < n) {
        if (bulk) {
            const std::size_t k = ring->pop_bulk(buf, 64);
            if (k == 0) { w.wait(); continue; }
            w.reset();
            for (std::size_t j = 0; j < k; ++j) checksum += buf[j].timestamp_us;
            got += k;
        } else {
            Reading r;
            if (!ring->try_pop(r)) { w.wait(); continue; }
            w.reset();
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
void report(const char* name, int runs, std::uint64_t n, bool bulk) {
    std::vector<double> r;
    run_once<Ring>(n / 10, bulk);  // warm-up: page in the ring, wake the cores
    for (int i = 0; i < runs; ++i) r.push_back(run_once<Ring>(n, bulk));
    std::sort(r.begin(), r.end());
    std::printf("%-28s %10.1f %10.1f %10.1f\n", name, r[r.size() / 2], r.front(), r.back());
}

}  // namespace

int main(int argc, char** argv) {
    const std::uint64_t n = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 20'000'000ull;
    const int runs = argc > 2 ? std::atoi(argv[2]) : 7;
    prefer_fast_cores();
    std::printf("items/run=%llu runs=%d capacity=%zu item=%zuB hw_threads=%u\n",
                static_cast<unsigned long long>(n), runs, kCap, sizeof(Reading),
                std::thread::hardware_concurrency());
    std::printf("%-28s %10s %10s %10s\n", "variant (Mitems/s)", "median", "min", "max");
    report<etg::SpscRingBuffer<Reading, kCap>>("spsc lock-free, single pop", runs, n, false);
    report<etg::SpscRingBuffer<Reading, kCap>>("spsc lock-free, bulk pop", runs, n, true);
    report<etg::MutexRingBuffer<Reading, kCap>>("mutex, single pop", runs, n, false);
    report<etg::MutexRingBuffer<Reading, kCap>>("mutex, bulk pop", runs, n, true);
    return 0;
}
