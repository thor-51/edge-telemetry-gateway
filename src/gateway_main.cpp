// etg-gateway: the edge daemon.
//
//   etg-gateway --host 127.0.0.1 --port 9000 --proto tcp --rate 10000 --duration 10
//
// Prints a one-line JSON summary on exit (also on SIGINT/SIGTERM).
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <map>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <thread>

#include "etg/cli.hpp"
#include "etg/clock.hpp"
#include "etg/gateway.hpp"
#include "etg/tls.hpp"
#include "etg/udp_auth.hpp"

namespace {

std::atomic<bool> g_stop{false};
extern "C" void on_signal(int) { g_stop.store(true); }

void usage() {
    std::fprintf(stderr,
                 "usage: etg-gateway [options]\n"
                 "Needs credentials: --tls-* (TCP) or --udp-key (UDP). Without them it\n"
                 "refuses to start unless --insecure is given.\n"
                 "  --insecure          send without authentication or encryption (testing only)\n"
                 "  --host H            collector host (default 127.0.0.1)\n"
                 "  --port P            collector port (default 9000)\n"
                 "  --proto tcp|udp     transport (default tcp)\n"
                 "  --device-id N       device id (default 1)\n"
                 "  --rate HZ           readings per second, 0 = unthrottled (default 1000)\n"
                 "  --sensors N         simulated sensors, 1-16 (default 4)\n"
                 "  --count N           stop after N readings, 0 = no limit (default 0)\n"
                 "  --duration S        stop after S seconds, 0 = no limit (default 0)\n"
                 "  --batch N           records per frame, 1-64 (default 64)\n"
                 "  --flush-us US       max wait before sending a partial frame (default 2000)\n"
                 "  --heartbeat-ms MS   idle heartbeat interval, 0 = off (default 1000)\n"
                 "  --overflow drop|block  ring-full policy (default drop)\n"
                 "  --ack / --no-ack    TCP: keep frames until the collector ACKs them,\n"
                 "                      resend after reconnect (default on)\n"
                 "  --ack-timeout-ms MS reconnect if no ACK progress for MS (default 2000)\n"
                 "  --window-frames N   ACK window, 1-4096 frames (~1 KiB each); caps\n"
                 "                      throughput at N x 64 records per round trip (default 64)\n"
                 "  --drop-rate F       inject: fraction of frames not sent (default 0)\n"
                 "  --corrupt-rate F    inject: fraction of frames with a flipped bit (default 0)\n"
                 "  --stats-interval S  print progress to stderr every S seconds, 0 = off (default 0)\n"
                 "Mutual TLS 1.3 (TCP only; all three files or none):\n"
                 "  --tls-ca FILE       CA the collector's certificate must chain to\n"
                 "  --tls-cert FILE     this device's certificate (CN etg-device-<device id>)\n"
                 "  --tls-key FILE      this device's private key\n"
                 "  --tls-server-name S name or IP the collector's certificate must match\n"
                 "                      (default: --host)\n"
                 "Authenticated UDP (HMAC-SHA256):\n"
                 "  --udp-key FILE      key file with a line for this --device-id\n"
                 "                      (\"<device id> <64 hex digits>\", chmod 600)\n");
}

void print_stats_json(const etg::Gateway& gw, double elapsed_s) {
    const etg::GatewayStats s = gw.stats();
    const double cpu = etg::cpu_seconds();
    std::printf(
        "{\"role\":\"gateway\",\"proto\":\"%s\",\"elapsed_s\":%.3f,\"produced\":%llu,"
        "\"dropped_overflow\":%llu,\"frames_sent\":%llu,\"records_sent\":%llu,\"bytes_sent\":%llu,"
        "\"heartbeats_sent\":%llu,\"send_errors\":%llu,\"connects\":%llu,\"reconnects\":%llu,"
        "\"injected_drops\":%llu,\"injected_drop_records\":%llu,\"injected_corruptions\":%llu,"
        "\"injected_corrupt_records\":%llu,\"ring_high_water\":%zu,\"ring_capacity\":%zu,"
        "\"max_rss_kib\":%llu,\"anon_rss_kib\":%llu,\"ack\":%s,\"acks_received\":%llu,"
        "\"frames_retransmitted\":%llu,\"ack_timeouts\":%llu,\"window_full_stalls\":%llu,"
        "\"nack_resends\":%llu,\"window_frames\":%zu,\"window_kib\":%zu,"
        "\"cpu_s\":%.3f,\"cpu_pct_of_core\":%.2f,\"cpu_ns_per_record\":%.1f,"
        "\"tls\":%s,\"tls_handshakes\":%llu,\"tls_failures\":%llu,\"tls_handshake_us_mean\":%.0f,"
        "\"tls_handshake_us_max\":%llu,\"udp_auth\":%s}\n",
        etg::to_string(gw.config().proto), elapsed_s, static_cast<unsigned long long>(s.produced),
        static_cast<unsigned long long>(s.dropped_overflow), static_cast<unsigned long long>(s.frames_sent),
        static_cast<unsigned long long>(s.records_sent), static_cast<unsigned long long>(s.bytes_sent),
        static_cast<unsigned long long>(s.heartbeats_sent), static_cast<unsigned long long>(s.send_errors),
        static_cast<unsigned long long>(s.connects), static_cast<unsigned long long>(s.reconnects),
        static_cast<unsigned long long>(s.injected_drops),
        static_cast<unsigned long long>(s.injected_drop_records),
        static_cast<unsigned long long>(s.injected_corruptions),
        static_cast<unsigned long long>(s.injected_corrupt_records), s.ring_high_water,
        etg::kRingCapacity, static_cast<unsigned long long>(etg::max_rss_kib()),
        static_cast<unsigned long long>(etg::anon_rss_kib()), gw.config().ack ? "true" : "false",
        static_cast<unsigned long long>(s.acks_received), static_cast<unsigned long long>(s.frames_retransmitted),
        static_cast<unsigned long long>(s.ack_timeouts), static_cast<unsigned long long>(s.window_full_stalls),
        static_cast<unsigned long long>(s.nack_resends), gw.config().window_frames,
        gw.config().window_frames * etg::RetransmitWindow::bytes_per_frame() / 1024, cpu,
        elapsed_s > 0 ? 100.0 * cpu / elapsed_s : 0.0,
        s.records_sent > 0 ? cpu * 1e9 / static_cast<double>(s.records_sent) : 0.0,
        gw.config().tls ? "true" : "false", static_cast<unsigned long long>(s.tls_handshakes),
        static_cast<unsigned long long>(s.tls_failures),
        s.tls_handshakes ? static_cast<double>(s.tls_handshake_us_total) / static_cast<double>(s.tls_handshakes)
                         : 0.0,
        static_cast<unsigned long long>(s.tls_handshake_us_max), gw.config().udp_auth ? "true" : "false");
    std::fflush(stdout);
}

}  // namespace

int main(int argc, char** argv) {
    etg::GatewayConfig cfg;
    double duration_s = 0;
    double stats_interval_s = 0;
    etg::tls::Files tls_files;
    std::string udp_key_file;
    bool insecure = false;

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
        if (a == "--host") cfg.host = val();
        else if (a == "--port") cfg.port = static_cast<std::uint16_t>(std::atoi(val()));
        else if (a == "--proto") {
            if (!etg::parse_proto(val(), cfg.proto)) { usage(); return 2; }
        }
        else if (a == "--device-id") cfg.device_id = static_cast<std::uint16_t>(std::atoi(val()));
        else if (a == "--rate") cfg.rate_hz = static_cast<std::uint32_t>(std::strtoul(val(), nullptr, 10));
        else if (a == "--sensors") cfg.num_sensors = static_cast<std::uint32_t>(std::atoi(val()));
        else if (a == "--count") cfg.max_readings = std::strtoull(val(), nullptr, 10);
        else if (a == "--duration") duration_s = std::atof(val());
        else if (a == "--batch") cfg.batch_size = static_cast<std::size_t>(std::atoi(val()));
        else if (a == "--flush-us") cfg.flush_us = static_cast<std::uint32_t>(std::atoi(val()));
        else if (a == "--heartbeat-ms") cfg.heartbeat_ms = static_cast<std::uint32_t>(std::atoi(val()));
        else if (a == "--overflow") {
            const std::string p = val();
            if (p == "drop") cfg.overflow = etg::OverflowPolicy::DropNewest;
            else if (p == "block") cfg.overflow = etg::OverflowPolicy::Block;
            else { usage(); return 2; }
        }
        else if (a == "--ack") cfg.ack = true;
        else if (a == "--no-ack") cfg.ack = false;
        else if (a == "--window-frames") cfg.window_frames = static_cast<std::size_t>(std::atoi(val()));
        else if (a == "--ack-timeout-ms") cfg.ack_timeout_ms = static_cast<std::uint32_t>(std::atoi(val()));
        else if (a == "--drop-rate") cfg.inject_drop_rate = std::atof(val());
        else if (a == "--corrupt-rate") cfg.inject_corrupt_rate = std::atof(val());
        else if (a == "--stats-interval") stats_interval_s = std::atof(val());
        else if (a == "--tls-ca") tls_files.ca = val();
        else if (a == "--tls-cert") tls_files.cert = val();
        else if (a == "--tls-key") tls_files.key = val();
        else if (a == "--tls-server-name") cfg.tls_server_name = val();
        else if (a == "--insecure") insecure = true;
        else if (a == "--udp-key") udp_key_file = val();
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else if (a == "--version") { std::printf("etg-gateway %s\n", ETG_VERSION); return 0; }
        else { std::fprintf(stderr, "unknown option %s\n", a.c_str()); usage(); return 2; }
    }

    if (!tls_files.ca.empty() || !tls_files.cert.empty() || !tls_files.key.empty()) {
        if (cfg.proto != etg::Proto::Tcp) {
            std::fprintf(stderr, "etg-gateway: TLS needs --proto tcp\n");
            return 2;
        }
        std::string err;
        cfg.tls = etg::tls::Context::create(etg::tls::Context::Role::Client, tls_files, &err);
        if (!cfg.tls) {
            std::fprintf(stderr, "etg-gateway: %s\n", err.c_str());
            return 2;
        }
        // Fail at startup, not at the collector: a certificate issued for
        // another device would be rejected on every connection.
        const int cert_device = etg::tls::device_id_from_cert_file(tls_files.cert, &err);
        if (cert_device < 0) {
            std::fprintf(stderr, "etg-gateway: %s: %s\n", tls_files.cert.c_str(), err.c_str());
            return 2;
        }
        if (cert_device != cfg.device_id) {
            std::fprintf(stderr, "etg-gateway: certificate is for device %d but --device-id is %u\n", cert_device,
                         cfg.device_id);
            return 2;
        }
    }

    if (!udp_key_file.empty()) {
        if (cfg.proto != etg::Proto::Udp) {
            std::fprintf(stderr, "etg-gateway: --udp-key needs --proto udp (TCP uses TLS)\n");
            return 2;
        }
        if (!etg::udp_auth::available()) {
            std::fprintf(stderr, "etg-gateway: this build has no OpenSSL (configure with -DETG_TLS=ON)\n");
            return 2;
        }
        std::map<std::uint16_t, etg::udp_auth::Key> keys;
        std::string err;
        if (!etg::udp_auth::load_keys(udp_key_file, keys, &err)) {
            std::fprintf(stderr, "etg-gateway: %s\n", err.c_str());
            return 2;
        }
        const auto it = keys.find(cfg.device_id);
        if (it == keys.end()) {
            std::fprintf(stderr, "etg-gateway: %s has no key for device %u\n", udp_key_file.c_str(), cfg.device_id);
            return 2;
        }
        cfg.udp_auth = true;
        cfg.udp_key = it->second;
    }

    // Secure by default: no credentials means no start, unless the caller
    // says, explicitly, that unauthenticated is what they want.
    const bool has_credentials = cfg.tls != nullptr || cfg.udp_auth;
    if (insecure && has_credentials) {
        std::fprintf(stderr, "etg-gateway: --insecure conflicts with --tls-* / --udp-key\n");
        return 2;
    }
    if (!has_credentials && !insecure) {
        std::fprintf(stderr,
                     "etg-gateway: refusing to send unauthenticated data. Give --tls-ca/--tls-cert/--tls-key\n"
                     "  (TCP) or --udp-key (UDP); see scripts/make_certs.sh and scripts/make_udp_keys.sh.\n"
                     "  To run without authentication anyway (testing only), add --insecure.\n");
        return 2;
    }
    if (insecure) {
        std::fprintf(stderr, "etg-gateway: WARNING: --insecure: data is sent without authentication or "
                             "encryption\n");
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    // The gateway holds the ring buffer inline (128 KiB), so it goes on the
    // heap once at startup rather than on main's stack.
    auto gw = std::make_unique<etg::Gateway>(cfg);
    std::fprintf(stderr, "etg-gateway: device=%u session=%u %s%s://%s:%u rate=%u/s window=%zu frames (%zu KiB)\n",
                 gw->config().device_id, gw->config().session_id, etg::to_string(cfg.proto), cfg.tls ? "+tls" : (cfg.udp_auth ? "+hmac" : ""),
                 cfg.host.c_str(), cfg.port, cfg.rate_hz, gw->config().window_frames,
                 gw->config().window_frames * etg::RetransmitWindow::bytes_per_frame() / 1024);

    const auto t0 = std::chrono::steady_clock::now();
    auto last_report = t0;
    gw->start();

    while (!g_stop.load() && !gw->finished()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        const auto now = std::chrono::steady_clock::now();
        const double elapsed = std::chrono::duration<double>(now - t0).count();
        if (duration_s > 0 && elapsed >= duration_s) break;
        if (stats_interval_s > 0 &&
            std::chrono::duration<double>(now - last_report).count() >= stats_interval_s) {
            last_report = now;
            const etg::GatewayStats s = gw->stats();
            std::fprintf(stderr, "[%.1fs] produced=%llu sent=%llu dropped=%llu reconnects=%llu\n", elapsed,
                         static_cast<unsigned long long>(s.produced),
                         static_cast<unsigned long long>(s.records_sent),
                         static_cast<unsigned long long>(s.dropped_overflow),
                         static_cast<unsigned long long>(s.reconnects));
        }
    }

    gw->stop(1000);
    if (gw->stats().tls_failures > 0) {
        std::fprintf(stderr, "etg-gateway: last TLS failure: %s\n", gw->last_tls_error().c_str());
    }
    const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    print_stats_json(*gw, elapsed);
    return 0;
}
