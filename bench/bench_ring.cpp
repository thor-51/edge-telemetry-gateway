// Producer/consumer throughput: lock-free SPSC ring vs mutex ring.
// Moves N 16-byte Readings from one thread to another and reports the median
// (and min-max spread) of several runs in millions of items per second.
//
// It also reports the average ring fill level seen by the consumer. SPSC
// throughput depends heavily on it: a nearly full ring lets each core work
// out of its own cache, while a nearly empty ring makes producer and consumer
// touch the same cache lines for every item.
//
// The "backoff" variant tests that directly: when the consumer gets a small
// batch it waits 2 us before polling again, like the gateway's sender does
// (it sleeps when its batch is not full). That lets the ring fill up
// between polls, so producer and consumer stop trading cache lines.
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

enum class Mode { Single, Bulk, BulkBackoff };

// Busy-wait for `ns` nanoseconds. Spinning on the clock keeps the timing
// precise at microsecond scale, where sleep() would oversleep badly.
inline void spin_for_ns(std::int64_t ns) noexcept {
    const auto until = std::chrono::steady_clock::now() + std::chrono::nanoseconds(ns);
    while (std::chrono::steady_clock::now() < until) cpu_relax();
}

constexpr std::size_t kSmallBatch = 32;
constexpr std::int64_t kBackoffNs = 2000;

struct RunResult {
    double mitems_per_s = 0;
    double avg_fill = 0;  // fraction of capacity, sampled by the consumer
};

template <typename Ring>
RunResult run_once(std::uint64_t n, Mode mode) {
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
    std::uint64_t next_sample = 0, fill_sum = 0, fill_samples = 0;
    Reading buf[64];
    Waiter w;
    while (got < n) {
        if (got >= next_sample) {
            // Sparse sampling so the measurement barely perturbs the run.
            fill_sum += ring->size_approx();
            ++fill_samples;
            next_sample = got + 4096;
        }
        if (mode != Mode::Single) {
            const std::size_t k = ring->pop_bulk(buf, 64);
            if (k == 0 && mode == Mode::Bulk) { w.wait(); continue; }
            w.reset();
            for (std::size_t j = 0; j < k; ++j) checksum += buf[j].timestamp_us;
            got += k;
            if (mode == Mode::BulkBackoff && k < kSmallBatch && got < n) spin_for_ns(kBackoffNs);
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
    RunResult r;
    r.mitems_per_s = static_cast<double>(n) / secs / 1e6;
    r.avg_fill = fill_samples ? static_cast<double>(fill_sum) / static_cast<double>(fill_samples) /
                                    static_cast<double>(Ring::capacity())
                              : 0.0;
    return r;
}

template <typename Ring>
void report(const char* name, int runs, std::uint64_t n, Mode mode) {
    std::vector<double> rates;
    double fill = 0;
    run_once<Ring>(n / 10, mode);  // warm-up: page in the ring, wake the cores
    for (int i = 0; i < runs; ++i) {
        const RunResult r = run_once<Ring>(n, mode);
        rates.push_back(r.mitems_per_s);
        fill += r.avg_fill;
    }
    std::sort(rates.begin(), rates.end());
    std::printf("%-28s %10.1f %10.1f %10.1f %9.0f%%\n", name, rates[rates.size() / 2], rates.front(),
                rates.back(), 100.0 * fill / runs);
}

}  // namespace

int main(int argc, char** argv) {
    const std::uint64_t n = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 20'000'000ull;
    const int runs = argc > 2 ? std::atoi(argv[2]) : 7;
    prefer_fast_cores();
    std::printf("items/run=%llu runs=%d capacity=%zu item=%zuB hw_threads=%u\n",
                static_cast<unsigned long long>(n), runs, kCap, sizeof(Reading),
                std::thread::hardware_concurrency());
    std::printf("%-28s %10s %10s %10s %10s\n", "variant (Mitems/s)", "median", "min", "max", "avg fill");
    using Spsc = etg::SpscRingBuffer<Reading, kCap>;
    using Mutex = etg::MutexRingBuffer<Reading, kCap>;
    report<Spsc>("spsc lock-free, single pop", runs, n, Mode::Single);
    report<Spsc>("spsc lock-free, bulk pop", runs, n, Mode::Bulk);
    report<Spsc>("spsc lock-free, bulk+backoff", runs, n, Mode::BulkBackoff);
    report<Mutex>("mutex, single pop", runs, n, Mode::Single);
    report<Mutex>("mutex, bulk pop", runs, n, Mode::Bulk);
    report<Mutex>("mutex, bulk+backoff", runs, n, Mode::BulkBackoff);
    return 0;
}
