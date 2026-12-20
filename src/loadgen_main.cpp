// etg-loadgen: many simulated devices from one process, for scaling tests.
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "etg/cli.hpp"
#include "etg/loadgen.hpp"

namespace {

std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop = true; }

void usage() {
    std::fprintf(stderr,
                 "usage: etg-loadgen [options]\n"
                 "Simulates many devices sending to one collector, to measure how it scales.\n"
                 "Needs --tls-dir (mutual TLS) or --insecure, like the other programs.\n"
                 "  --host H                collector address or host name (default 127.0.0.1)\n"
                 "  --port P                collector port (default 9000)\n"
                 "  --devices N             simulated devices (default 100)\n"
                 "  --first-device-id ID    device ids are ID, ID+1, ... (default 1)\n"
                 "  --rate R                readings per second, per device (default 100)\n"
                 "  --records-per-frame K   readings per frame (default 10)\n"
                 "  --duration S            seconds of sending once all devices are connected (default 10)\n"
                 "  --tls-dir DIR           ca.crt and device-<id>.crt/.key for every device\n"
                 "                          (scripts/make_certs.sh DIR 1 2 ... writes these)\n"
                 "  --tls-server-name S     name the collector's certificate must match (default --host)\n"
                 "  --insecure              plaintext, no authentication (testing only)\n"
                 "Prints one JSON line when every device has connected, and one at the end.\n");
}

void print_connected(const etg::LoadGenStats& s) {
    std::printf("{\"event\":\"connected\",\"devices_connected\":%zu,\"connect_failures\":%zu,\"connect_s\":%.3f}\n",
                s.devices_connected, s.connect_failures, s.connect_s);
    std::fflush(stdout);
}

}  // namespace

int main(int argc, char** argv) {
    etg::LoadGenConfig cfg;
    bool insecure = false;
    etg::cli::Args args(argc, argv);  // also accept --name=value
    argc = args.argc();
    argv = args.argv();
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto val = [&]() -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "etg-loadgen: %s needs a value\n", a.c_str());
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--host") cfg.host = val();
        else if (a == "--port") cfg.port = static_cast<std::uint16_t>(std::atoi(val()));
        else if (a == "--devices") cfg.devices = std::strtoul(val(), nullptr, 10);
        else if (a == "--first-device-id") cfg.first_device_id = static_cast<std::uint16_t>(std::atoi(val()));
        else if (a == "--rate") cfg.rate_hz = std::atof(val());
        else if (a == "--records-per-frame") cfg.records_per_frame = std::strtoul(val(), nullptr, 10);
        else if (a == "--duration") cfg.duration_s = std::atof(val());
        else if (a == "--tls-dir") cfg.tls_dir = val();
        else if (a == "--tls-server-name") cfg.tls_server_name = val();
        else if (a == "--insecure") insecure = true;
        else if (a == "--version") {
            std::printf("etg-loadgen %s\n", ETG_VERSION);
            return 0;
        } else if (a == "--help" || a == "-h") {
            usage();
            return 0;
        } else {
            std::fprintf(stderr, "etg-loadgen: unknown option %s\n", a.c_str());
            usage();
            return 2;
        }
    }
    if (insecure && !cfg.tls_dir.empty()) {
        std::fprintf(stderr, "etg-loadgen: --insecure conflicts with --tls-dir\n");
        return 2;
    }
    if (!insecure && cfg.tls_dir.empty()) {
        std::fprintf(stderr,
                     "etg-loadgen: refusing to send unauthenticated data. Give --tls-dir (see\n"
                     "  scripts/make_certs.sh), or --insecure to run without authentication (testing only).\n");
        return 2;
    }
    if (cfg.first_device_id + cfg.devices - 1 > 0xFFFF) {
        std::fprintf(stderr, "etg-loadgen: device ids would go past 65535\n");
        return 2;
    }
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    etg::LoadGen gen(cfg);
    std::string err;
    if (!gen.run(g_stop, &err, print_connected)) {
        std::fprintf(stderr, "etg-loadgen: %s\n", err.c_str());
        return 1;
    }
    const etg::LoadGenStats s = gen.stats();
    std::printf(
        "{\"event\":\"done\",\"devices\":%zu,\"devices_connected\":%zu,\"connect_failures\":%zu,\"connect_s\":%.3f,"
        "\"send_s\":%.3f,\"frames_sent\":%llu,\"records_sent\":%llu,\"bytes_sent\":%llu,\"bytes_received\":%llu,"
        "\"stalled\":%llu,\"disconnects\":%llu}\n",
        cfg.devices, s.devices_connected, s.connect_failures, s.connect_s, s.send_s,
        static_cast<unsigned long long>(s.frames_sent), static_cast<unsigned long long>(s.records_sent),
        static_cast<unsigned long long>(s.bytes_sent), static_cast<unsigned long long>(s.bytes_received),
        static_cast<unsigned long long>(s.stalled), static_cast<unsigned long long>(s.disconnects));
    return 0;
}
