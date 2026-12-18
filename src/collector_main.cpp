// etg-collector: the cloud-side receiver.
//
//   etg-collector --proto tcp --port 9000 [--expect N] [--duration S]
//
// Prints a one-line JSON summary on exit.
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#include "etg/collector.hpp"

namespace {

std::atomic<bool> g_stop{false};
extern "C" void on_signal(int) { g_stop.store(true); }

void usage() {
    std::fprintf(stderr,
                 "usage: etg-collector [options]\n"
                 "  --proto tcp|udp   transport (default tcp)\n"
                 "  --bind ADDR       IPv4 address to bind (default 127.0.0.1)\n"
                 "  --port P          port, 0 = ephemeral (default 9000)\n"
                 "  --expect N        exit after N records (default 0 = run until signal)\n"
                 "  --duration S      exit after S seconds (default 0 = no limit)\n");
}

}  // namespace

int main(int argc, char** argv) {
    etg::CollectorConfig cfg;
    unsigned long long expect = 0;
    double duration_s = 0;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto val = [&]() -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "missing value for %s\n", a.c_str());
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--proto") {
            if (!etg::parse_proto(val(), cfg.proto)) { usage(); return 2; }
        }
        else if (a == "--bind") cfg.bind = val();
        else if (a == "--port") cfg.port = static_cast<std::uint16_t>(std::atoi(val()));
        else if (a == "--expect") expect = std::strtoull(val(), nullptr, 10);
        else if (a == "--duration") duration_s = std::atof(val());
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { std::fprintf(stderr, "unknown option %s\n", a.c_str()); usage(); return 2; }
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    etg::Collector collector(cfg);
    std::string err;
    if (!collector.open(&err)) {
        std::fprintf(stderr, "etg-collector: %s\n", err.c_str());
        return 1;
    }
    std::fprintf(stderr, "etg-collector: listening %s://%s:%u\n", etg::to_string(cfg.proto), cfg.bind.c_str(),
                 collector.port());

    collector.run(g_stop, expect, static_cast<std::uint64_t>(duration_s * 1000));

    const etg::CollectorStats s = collector.stats();
    const double span_s =
        s.last_record_us > s.first_record_us ? static_cast<double>(s.last_record_us - s.first_record_us) / 1e6 : 0.0;
    const double rate = span_s > 0 ? static_cast<double>(s.records) / span_s : 0.0;
    std::printf(
        "{\"role\":\"collector\",\"proto\":\"%s\",\"connections\":%llu,\"bytes_received\":%llu,"
        "\"frames_ok\":%llu,\"records\":%llu,\"heartbeats\":%llu,\"crc_errors\":%llu,"
        "\"header_errors\":%llu,\"bytes_skipped\":%llu,\"duplicate_frames\":%llu,\"missing_frames\":%llu,\"acks_sent\":%llu,\"nacks_sent\":%llu,\"gaps_filled\":%llu,"
        "\"records_per_s\":%.1f,\"latency_us\":{\"count\":%llu,\"mean\":%.1f,\"p50\":%llu,\"p90\":%llu,"
        "\"p99\":%llu,\"p999\":%llu,\"max\":%llu,\"over_range\":%llu}}\n",
        etg::to_string(cfg.proto), static_cast<unsigned long long>(s.connections),
        static_cast<unsigned long long>(s.bytes_received), static_cast<unsigned long long>(s.frames_ok),
        static_cast<unsigned long long>(s.records), static_cast<unsigned long long>(s.heartbeats),
        static_cast<unsigned long long>(s.crc_errors), static_cast<unsigned long long>(s.header_errors),
        static_cast<unsigned long long>(s.bytes_skipped), static_cast<unsigned long long>(s.duplicate_frames),
        static_cast<unsigned long long>(s.missing_frames), static_cast<unsigned long long>(s.acks_sent),
        static_cast<unsigned long long>(s.nacks_sent), static_cast<unsigned long long>(s.gaps_filled), rate,
        static_cast<unsigned long long>(s.latency.count), s.latency.mean_us,
        static_cast<unsigned long long>(s.latency.p50_us), static_cast<unsigned long long>(s.latency.p90_us),
        static_cast<unsigned long long>(s.latency.p99_us), static_cast<unsigned long long>(s.latency.p999_us),
        static_cast<unsigned long long>(s.latency.max_us),
        static_cast<unsigned long long>(s.latency.over_range));
    return 0;
}
