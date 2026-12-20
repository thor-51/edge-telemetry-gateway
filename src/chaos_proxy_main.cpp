// etg-chaos-proxy: put a misbehaving network between gateway and collector.
//
//   etg-collector   --port 9000
//   etg-chaos-proxy --listen-port 9100 --upstream-port 9000 --delay-ms 25 --reset-every-ms 500
//   etg-gateway     --port 9100 --rate 20000 --stats-interval 1
//
// Prints a one-line JSON summary on exit.
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#include "etg/cli.hpp"
#include "etg/chaos_proxy.hpp"

namespace {

std::atomic<bool> g_stop{false};
extern "C" void on_signal(int) { g_stop.store(true); }

void usage() {
    std::fprintf(stderr,
                 "usage: etg-chaos-proxy [options]\n"
                 "  --proto tcp|udp         transport (default tcp)\n"
                 "  --listen-host ADDR      IPv4 address to listen on (default 127.0.0.1)\n"
                 "  --listen-port P         port the gateway connects to (default 9100)\n"
                 "  --upstream-host H       collector address or host name (default 127.0.0.1)\n"
                 "  --upstream-port P       collector port (default 9000)\n"
                 "  --delay-ms MS           delay added in each direction (default 0)\n"
                 "  --reset-every-ms MS     TCP: abort each connection after ~MS (+/-50%%), 0 = never\n"
                 "  --udp-drop-rate F       UDP: fraction of datagrams to drop (default 0)\n"
                 "  --seed N                random seed (default 1)\n"
                 "  --duration S            exit after S seconds, 0 = until signal (default 0)\n");
}

}  // namespace

int main(int argc, char** argv) {
    etg::ChaosConfig cfg;
    cfg.listen_port = 9100;
    cfg.upstream_port = 9000;
    double duration_s = 0;

    etg::cli::Args args(argc, argv);  // also accept --name=value
    argc = args.argc();
    argv = args.argv();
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
        else if (a == "--listen-host") cfg.listen_host = val();
        else if (a == "--listen-port") cfg.listen_port = static_cast<std::uint16_t>(std::atoi(val()));
        else if (a == "--upstream-host") cfg.upstream_host = val();
        else if (a == "--upstream-port") cfg.upstream_port = static_cast<std::uint16_t>(std::atoi(val()));
        else if (a == "--delay-ms") cfg.delay_ms = static_cast<std::uint32_t>(std::atoi(val()));
        else if (a == "--reset-every-ms") cfg.reset_every_ms = static_cast<std::uint32_t>(std::atoi(val()));
        else if (a == "--udp-drop-rate") cfg.udp_drop_rate = std::atof(val());
        else if (a == "--seed") cfg.seed = std::strtoull(val(), nullptr, 10);
        else if (a == "--duration") duration_s = std::atof(val());
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else if (a == "--version") { std::printf("etg-chaos-proxy %s\n", ETG_VERSION); return 0; }
        else { std::fprintf(stderr, "unknown option %s\n", a.c_str()); usage(); return 2; }
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    etg::ChaosProxy proxy(cfg);
    std::string err;
    if (!proxy.open(&err)) {
        std::fprintf(stderr, "etg-chaos-proxy: %s\n", err.c_str());
        return 1;
    }
    std::fprintf(stderr, "etg-chaos-proxy: %s :%u -> %s:%u delay=%ums reset_every=%ums udp_drop=%.3f\n",
                 etg::to_string(cfg.proto), proxy.port(), cfg.upstream_host.c_str(), cfg.upstream_port,
                 cfg.delay_ms, cfg.reset_every_ms, cfg.udp_drop_rate);

    std::thread timer;
    if (duration_s > 0) {
        timer = std::thread([duration_s] {
            const auto end = std::chrono::steady_clock::now() + std::chrono::duration<double>(duration_s);
            while (!g_stop.load() && std::chrono::steady_clock::now() < end) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            g_stop.store(true);
        });
    }
    proxy.run(g_stop);
    if (timer.joinable()) timer.join();

    const etg::ChaosStats s = proxy.stats();
    std::printf("{\"role\":\"chaos-proxy\",\"proto\":\"%s\",\"connections\":%llu,\"resets\":%llu,"
                "\"bytes_to_upstream\":%llu,\"bytes_to_client\":%llu,\"udp_forwarded\":%llu,"
                "\"udp_dropped\":%llu}\n",
                etg::to_string(cfg.proto), static_cast<unsigned long long>(s.connections),
                static_cast<unsigned long long>(s.resets), static_cast<unsigned long long>(s.bytes_to_upstream),
                static_cast<unsigned long long>(s.bytes_to_client), static_cast<unsigned long long>(s.udp_forwarded),
                static_cast<unsigned long long>(s.udp_dropped));
    return 0;
}
