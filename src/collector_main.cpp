// etg-collector: the cloud-side receiver.
//
//   etg-collector --proto tcp --port 9000 [--expect N] [--duration S]
//
// Prints a one-line JSON summary on exit.
#include <atomic>
#include <chrono>
#include <memory>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#include "etg/cli.hpp"
#include "etg/clock.hpp"
#include "etg/collector.hpp"
#include "etg/metrics.hpp"
#include "etg/mqtt_bridge.hpp"
#include "etg/tls.hpp"
#include "etg/udp_auth.hpp"

namespace {

std::atomic<bool> g_stop{false};
extern "C" void on_signal(int) { g_stop.store(true); }

void usage() {
    std::fprintf(stderr,
                 "usage: etg-collector [options]\n"
                 "Needs credentials: --tls-* (TCP) or --udp-keys (UDP). Without them it\n"
                 "refuses to start unless --insecure is given.\n"
                 "  --insecure        accept unauthenticated data from anyone (testing only)\n"
                 "  --proto tcp|udp   transport (default tcp)\n"
                 "  --bind ADDR       IPv4 address to bind (default 127.0.0.1)\n"
                 "  --port P          port, 0 = ephemeral (default 9000)\n"
                 "  --expect N        exit after N records (default 0 = run until signal)\n"
                 "  --duration S      exit after S seconds (default 0 = no limit)\n"
                 "  --session-idle-timeout-s S  free a session's state after S s without frames\n"
                 "                    or heartbeats (default 600; 0 = never)\n"
                 "  --max-sessions N  most sessions tracked at once; frames for more are dropped\n"
                 "                    and counted (default 262144)\n"
                 "  --event-loop E    auto|epoll|kqueue|poll: how TCP connections are watched\n"
                 "                    (default auto: epoll on Linux, kqueue on macOS; poll\n"
                 "                    costs per open connection and is kept for comparison)\n"
                 "Mutual TLS 1.3 (TCP only; all three files or none):\n"
                 "  --tls-ca FILE     CA that gateway certificates must chain to\n"
                 "  --tls-cert FILE   this collector's certificate\n"
                 "  --tls-key FILE    this collector's private key\n"
                 "  --tls-handshake-timeout-ms MS  drop connections that don't finish the\n"
                 "                    handshake in time (default 5000)\n"
                 "Authenticated UDP (HMAC-SHA256; datagrams without a valid tag are dropped):\n"
                 "  --udp-keys FILE   one \"<device id> <64 hex digits>\" line per device (chmod 600)\n"
                 "  --udp-max-age-ms MS   reject frames older than this (default 30000)\n"
                 "  --udp-max-skew-ms MS  allowed clock difference to devices (default 5000)\n"
                 "MQTT bridge (off unless --mqtt-host is given):\n"
                 "  --mqtt-host H         broker host\n"
                 "  --mqtt-port P         broker port (default 1883)\n"
                 "  --mqtt-qos 0|1        delivery guarantee to the broker (default 1)\n"
                 "  --mqtt-topic-prefix S topics are S/<device_id>/telemetry (default etg)\n"
                 "  --mqtt-client-id S    MQTT client id (default etg-collector)\n"
                 "  --mqtt-queue N        messages buffered while the broker is slow or down (default 10000)\n"
                 "Prometheus metrics (off unless --metrics-port is given):\n"
                 "  --metrics-port P      serve GET /metrics on this TCP port\n"
                 "  --metrics-bind ADDR   address to serve it on (default 127.0.0.1: it shows device\n"
                 "                        ids and live sensor values, so keep it off public networks)\n");
}

}  // namespace

int main(int argc, char** argv) {
    etg::CollectorConfig cfg;
    unsigned long long expect = 0;
    double duration_s = 0;
    etg::MqttBridgeConfig mqtt;
    int metrics_port = -1;  // -1: off
    std::string metrics_bind = "127.0.0.1";
    std::string mqtt_host;
    etg::tls::Files tls_files;
    std::string udp_keys_file;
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
        if (a == "--proto") {
            if (!etg::parse_proto(val(), cfg.proto)) { usage(); return 2; }
        }
        else if (a == "--bind") cfg.bind = val();
        else if (a == "--port") cfg.port = static_cast<std::uint16_t>(std::atoi(val()));
        else if (a == "--expect") expect = std::strtoull(val(), nullptr, 10);
        else if (a == "--duration") duration_s = std::atof(val());
        else if (a == "--tls-ca") tls_files.ca = val();
        else if (a == "--tls-cert") tls_files.cert = val();
        else if (a == "--tls-key") tls_files.key = val();
        else if (a == "--event-loop") {
            const std::string v = val();
            if (!etg::Poller::parse(v, &cfg.event_loop)) {
                std::fprintf(stderr, "etg-collector: --event-loop %s is not available here (have:", v.c_str());
                for (const auto b : etg::Poller::available()) std::fprintf(stderr, " %s", etg::Poller::name(b));
                std::fprintf(stderr, ")\n");
                return 2;
            }
        }
        else if (a == "--tls-handshake-timeout-ms") {
            cfg.tls_handshake_timeout_ms = static_cast<std::uint32_t>(std::strtoul(val(), nullptr, 10));
        }
        else if (a == "--udp-keys") udp_keys_file = val();
        else if (a == "--metrics-port") metrics_port = std::atoi(val());
        else if (a == "--metrics-bind") metrics_bind = val();
        else if (a == "--insecure") insecure = true;
        else if (a == "--udp-max-age-ms") cfg.udp_max_age_ms = std::strtoull(val(), nullptr, 10);
        else if (a == "--udp-max-skew-ms") cfg.udp_max_skew_ms = std::strtoull(val(), nullptr, 10);
        else if (a == "--session-idle-timeout-s") cfg.session_idle_timeout_ms = 1000 * std::strtoull(val(), nullptr, 10);
        else if (a == "--max-sessions") cfg.max_sessions = std::strtoull(val(), nullptr, 10);
        else if (a == "--mqtt-host") mqtt_host = val();
        else if (a == "--mqtt-port") mqtt.client.port = static_cast<std::uint16_t>(std::atoi(val()));
        else if (a == "--mqtt-qos") mqtt.qos = static_cast<std::uint8_t>(std::atoi(val()) ? 1 : 0);
        else if (a == "--mqtt-topic-prefix") mqtt.topic_prefix = val();
        else if (a == "--mqtt-client-id") mqtt.client.client_id = val();
        else if (a == "--mqtt-queue") mqtt.queue_limit = static_cast<std::size_t>(std::strtoull(val(), nullptr, 10));
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else if (a == "--version") { std::printf("etg-collector %s\n", ETG_VERSION); return 0; }
        else { std::fprintf(stderr, "unknown option %s\n", a.c_str()); usage(); return 2; }
    }

    if (!tls_files.ca.empty() || !tls_files.cert.empty() || !tls_files.key.empty()) {
        if (cfg.proto != etg::Proto::Tcp) {
            std::fprintf(stderr, "etg-collector: TLS needs --proto tcp\n");
            return 2;
        }
        std::string err;
        cfg.tls = etg::tls::Context::create(etg::tls::Context::Role::Server, tls_files, &err);
        if (!cfg.tls) {
            std::fprintf(stderr, "etg-collector: %s\n", err.c_str());
            return 2;
        }
    }

    if (!udp_keys_file.empty()) {
        if (cfg.proto != etg::Proto::Udp) {
            std::fprintf(stderr, "etg-collector: --udp-keys needs --proto udp (TCP uses TLS)\n");
            return 2;
        }
        if (!etg::udp_auth::available()) {
            std::fprintf(stderr, "etg-collector: this build has no OpenSSL (configure with -DETG_TLS=ON)\n");
            return 2;
        }
        std::string err;
        if (!etg::udp_auth::load_keys(udp_keys_file, cfg.udp_keys, &err)) {
            std::fprintf(stderr, "etg-collector: %s\n", err.c_str());
            return 2;
        }
    }

    // Secure by default: without credentials, anyone could send data as any
    // device, so that has to be asked for explicitly.
    const bool has_credentials = cfg.tls != nullptr || !cfg.udp_keys.empty();
    if (insecure && has_credentials) {
        std::fprintf(stderr, "etg-collector: --insecure conflicts with --tls-* / --udp-keys\n");
        return 2;
    }
    if (!has_credentials && !insecure) {
        std::fprintf(stderr,
                     "etg-collector: refusing to accept unauthenticated data. Give --tls-ca/--tls-cert/--tls-key\n"
                     "  (TCP) or --udp-keys (UDP); see scripts/make_certs.sh and scripts/make_udp_keys.sh.\n"
                     "  To accept unauthenticated data from anyone (testing only), add --insecure.\n");
        return 2;
    }
    if (insecure) {
        std::fprintf(stderr, "etg-collector: WARNING: --insecure: accepting unauthenticated data from anyone\n");
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    etg::Collector collector(cfg);
    std::string err;
    if (!collector.open(&err)) {
        std::fprintf(stderr, "etg-collector: %s\n", err.c_str());
        return 1;
    }
    std::fprintf(stderr, "etg-collector: listening %s://%s:%u%s\n", etg::to_string(cfg.proto), cfg.bind.c_str(),
                 collector.port(),
                 cfg.tls ? " (mutual TLS 1.3, client certificates required)"
                         : (!cfg.udp_keys.empty() ? " (authenticated: HMAC-SHA256 required on every datagram)" : ""));

    std::unique_ptr<etg::MqttBridge> bridge;
    if (!mqtt_host.empty()) {
        mqtt.client.host = mqtt_host;
        bridge = std::make_unique<etg::MqttBridge>(mqtt);
        collector.set_mqtt_bridge(bridge.get());
        bridge->start();
        std::fprintf(stderr, "etg-collector: forwarding to mqtt://%s:%u topic %s/<device>/telemetry qos %u\n",
                     mqtt_host.c_str(), mqtt.client.port, mqtt.topic_prefix.c_str(), mqtt.qos);
    }

    std::unique_ptr<etg::metrics::HttpServer> metrics;
    if (metrics_port >= 0) {
        const auto started = std::chrono::steady_clock::now();
        const etg::MqttBridge* b = bridge.get();
        const bool tls = cfg.tls != nullptr, udp_auth = !cfg.udp_keys.empty();
        const std::string proto = etg::to_string(cfg.proto);
        metrics = std::make_unique<etg::metrics::HttpServer>(
            metrics_bind, static_cast<std::uint16_t>(metrics_port), [&collector, b, tls, udp_auth, proto, started] {
                etg::metrics::Snapshot snap;
                snap.stats = collector.stats();
                snap.devices = collector.devices();
                snap.latency_buckets = collector.latency_buckets();
                if (b != nullptr) snap.mqtt = b->stats();
                snap.proto = proto;
                snap.tls = tls;
                snap.udp_auth = udp_auth;
                snap.uptime_s =
                    std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
                snap.now_us = etg::now_us();
                return etg::metrics::render(snap);
            });
        if (!metrics->start(&err)) {
            std::fprintf(stderr, "etg-collector: metrics: %s\n", err.c_str());
            return 1;
        }
        std::fprintf(stderr, "etg-collector: metrics at http://%s:%u/metrics\n", metrics_bind.c_str(),
                     metrics->port());
    }

    collector.run(g_stop, expect, static_cast<std::uint64_t>(duration_s * 1000));
    if (metrics) metrics->stop();
    if (bridge) bridge->stop(2000);  // flush what is queued, collect PUBACKs

    const etg::CollectorStats s = collector.stats();
    const double span_s =
        s.last_record_us > s.first_record_us ? static_cast<double>(s.last_record_us - s.first_record_us) / 1e6 : 0.0;
    const double rate = span_s > 0 ? static_cast<double>(s.records) / span_s : 0.0;
    std::printf(
        "{\"role\":\"collector\",\"proto\":\"%s\",\"event_loop\":\"%s\",\"connections\":%llu,\"bytes_received\":%llu,"
        "\"frames_ok\":%llu,\"records\":%llu,\"heartbeats\":%llu,\"crc_errors\":%llu,"
        "\"header_errors\":%llu,\"bytes_skipped\":%llu,\"duplicate_frames\":%llu,\"missing_frames\":%llu,\"acks_sent\":%llu,\"nacks_sent\":%llu,\"gaps_filled\":%llu,"
        "\"records_per_s\":%.1f,\"latency_us\":{\"count\":%llu,\"mean\":%.1f,\"p50\":%llu,\"p90\":%llu,"
        "\"p99\":%llu,\"p999\":%llu,\"max\":%llu,\"over_range\":%llu},"
        "\"tls\":%s,\"tls_handshakes\":%llu,\"tls_handshake_failures\":%llu,\"tls_handshake_timeouts\":%llu,"
        "\"identity_violations\":%llu,\"udp_auth\":%s,\"udp_auth_failures\":%llu,\"udp_unknown_device\":%llu,"
        "\"udp_stale\":%llu,\"sessions_active\":%llu,\"sessions_evicted\":%llu,\"sessions_resumed\":%llu,"
        "\"sessions_forgotten\":%llu,\"sessions_refused\":%llu}\n",
        etg::to_string(cfg.proto), etg::Poller::name(cfg.event_loop), static_cast<unsigned long long>(s.connections),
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
        static_cast<unsigned long long>(s.latency.over_range), cfg.tls ? "true" : "false",
        static_cast<unsigned long long>(s.tls_handshakes), static_cast<unsigned long long>(s.tls_handshake_failures),
        static_cast<unsigned long long>(s.tls_handshake_timeouts),
        static_cast<unsigned long long>(s.identity_violations), cfg.udp_keys.empty() ? "false" : "true",
        static_cast<unsigned long long>(s.udp_auth_failures), static_cast<unsigned long long>(s.udp_unknown_device),
        static_cast<unsigned long long>(s.udp_stale),
        static_cast<unsigned long long>(s.sessions_active), static_cast<unsigned long long>(s.sessions_evicted),
        static_cast<unsigned long long>(s.sessions_resumed), static_cast<unsigned long long>(s.sessions_forgotten),
        static_cast<unsigned long long>(s.sessions_refused));
    if (!s.last_tls_error.empty()) std::fprintf(stderr, "etg-collector: last TLS rejection: %s\n", s.last_tls_error.c_str());
    if (bridge) {
        const etg::MqttBridgeStats m = bridge->stats();
        std::printf("{\"role\":\"mqtt-bridge\",\"offered\":%llu,\"published\":%llu,\"acked\":%llu,"
                    "\"resent\":%llu,\"dropped_queue_full\":%llu,\"connects\":%llu,\"reconnects\":%llu,"
                    "\"connect_failures\":%llu,\"queued\":%zu}\n",
                    static_cast<unsigned long long>(m.offered), static_cast<unsigned long long>(m.published),
                    static_cast<unsigned long long>(m.acked), static_cast<unsigned long long>(m.resent),
                    static_cast<unsigned long long>(m.dropped_queue_full), static_cast<unsigned long long>(m.connects),
                    static_cast<unsigned long long>(m.reconnects), static_cast<unsigned long long>(m.connect_failures),
                    m.queued);
    }
    return 0;
}
