#include "etg/metrics.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <utility>

namespace etg::metrics {

namespace {

#if defined(MSG_NOSIGNAL)
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;  // macOS: SO_NOSIGPIPE is set on the socket
#endif

// Appends "# HELP" and "# TYPE" lines for one metric family.
void family(std::string& out, const char* name, const char* type, const char* help) {
    out += "# HELP ";
    out += name;
    out += ' ';
    out += help;
    out += "\n# TYPE ";
    out += name;
    out += ' ';
    out += type;
    out += '\n';
}

void sample(std::string& out, const char* name, const std::string& labels, double value) {
    char num[64];
    std::snprintf(num, sizeof num, "%.9g", value);  // 9 significant digits: plenty for metrics
    out += name;
    if (!labels.empty()) {
        out += '{';
        out += labels;
        out += '}';
    }
    out += ' ';
    out += num;
    out += '\n';
}

void sample(std::string& out, const char* name, const std::string& labels, std::uint64_t value) {
    out += name;
    if (!labels.empty()) {
        out += '{';
        out += labels;
        out += '}';
    }
    out += ' ';
    out += std::to_string(value);
    out += '\n';
}

void counter(std::string& out, const char* name, const char* help, std::uint64_t value) {
    family(out, name, "counter", help);
    sample(out, name, "", value);
}

std::string device_label(std::uint16_t id) { return "device=\"" + std::to_string(id) + "\""; }

}  // namespace

std::string render(const Snapshot& s) {
    std::string out;
    out.reserve(8192);
    const CollectorStats& c = s.stats;

    family(out, "etg_collector_info", "gauge", "Collector configuration (always 1).");
    sample(out, "etg_collector_info",
           "proto=\"" + s.proto + "\",tls=\"" + (s.tls ? "true" : "false") + "\",udp_auth=\"" +
               (s.udp_auth ? "true" : "false") + "\"",
           std::uint64_t{1});
    family(out, "etg_collector_uptime_seconds", "gauge", "Seconds since the collector started.");
    sample(out, "etg_collector_uptime_seconds", "", s.uptime_s);

    counter(out, "etg_collector_connections_total", "TCP connections accepted.", c.connections);
    counter(out, "etg_collector_bytes_received_total", "Bytes received, including rejected data.",
            c.bytes_received);
    counter(out, "etg_collector_frames_total", "Data frames accepted.", c.frames_ok);
    counter(out, "etg_collector_records_total", "Sensor readings accepted.", c.records);
    counter(out, "etg_collector_heartbeats_total", "Heartbeat frames accepted.", c.heartbeats);
    counter(out, "etg_collector_duplicate_frames_total", "Frames already accepted once (resends, replays).",
            c.duplicate_frames);
    counter(out, "etg_collector_missing_frames_total", "Sequence gaps, including ones still open.",
            c.missing_frames);
    counter(out, "etg_collector_gaps_filled_total", "TCP gaps filled by a later resend.", c.gaps_filled);
    counter(out, "etg_collector_crc_errors_total", "Frames rejected by CRC.", c.crc_errors);
    counter(out, "etg_collector_header_errors_total", "Frames rejected for a malformed header or length.",
            c.header_errors);
    counter(out, "etg_collector_acks_sent_total", "Cumulative ACKs sent (TCP).", c.acks_sent);
    counter(out, "etg_collector_nacks_sent_total", "NACKs sent for missing frames (TCP).", c.nacks_sent);
    counter(out, "etg_collector_tls_handshakes_total", "TLS handshakes completed with a valid device certificate.",
            c.tls_handshakes);
    counter(out, "etg_collector_tls_handshake_failures_total",
            "Connections refused during the TLS handshake (including timeouts).", c.tls_handshake_failures);
    counter(out, "etg_collector_identity_violations_total",
            "Connections closed for sending another device's data.", c.identity_violations);
    counter(out, "etg_collector_udp_auth_failures_total", "UDP datagrams with a wrong or missing tag.",
            c.udp_auth_failures);
    counter(out, "etg_collector_udp_unknown_device_total", "UDP datagrams from a device with no key.",
            c.udp_unknown_device);
    counter(out, "etg_collector_udp_stale_total", "UDP datagrams outside the time window (replays, clock skew).",
            c.udp_stale);
    family(out, "etg_collector_sessions", "gauge", "Device sessions with sequence state.");
    sample(out, "etg_collector_sessions", "", c.sessions_active);
    counter(out, "etg_collector_sessions_evicted_total", "Sessions freed after the idle timeout.",
            c.sessions_evicted);
    counter(out, "etg_collector_sessions_resumed_total", "Evicted sessions that came back and continued.",
            c.sessions_resumed);
    counter(out, "etg_collector_sessions_refused_total", "Frames dropped because max_sessions was reached.",
            c.sessions_refused);

    // Latency from the reading's timestamp to its arrival, as a histogram so
    // percentiles can be taken over any recent window.
    family(out, "etg_collector_latency_microseconds", "histogram",
           "Time from a reading being taken to it reaching the collector.");
    const auto& bounds = latency_bucket_bounds_us();
    for (std::size_t i = 0; i < bounds.size() && i < s.latency_buckets.size(); ++i) {
        sample(out, "etg_collector_latency_microseconds_bucket", "le=\"" + std::to_string(bounds[i]) + "\"",
               s.latency_buckets[i]);
    }
    sample(out, "etg_collector_latency_microseconds_bucket", "le=\"+Inf\"", c.latency.count);
    sample(out, "etg_collector_latency_microseconds_sum", "", c.latency.sum_us);
    sample(out, "etg_collector_latency_microseconds_count", "", c.latency.count);

    // Per device.
    struct PerDevice {
        const char* name;
        const char* help;
        std::uint64_t DeviceStats::*field;
    };
    static constexpr PerDevice kPerDevice[] = {
        {"etg_device_records_total", "Sensor readings accepted from this device.", &DeviceStats::records},
        {"etg_device_frames_total", "Data frames accepted from this device.", &DeviceStats::frames},
        {"etg_device_heartbeats_total", "Heartbeats from this device.", &DeviceStats::heartbeats},
        {"etg_device_missing_frames_total", "Sequence gaps for this device.", &DeviceStats::missing_frames},
        {"etg_device_duplicate_frames_total", "Frames from this device already accepted.",
         &DeviceStats::duplicate_frames},
    };
    for (const PerDevice& m : kPerDevice) {
        family(out, m.name, "counter", m.help);
        for (const auto& [id, d] : s.devices) sample(out, m.name, device_label(id), d.*m.field);
    }
    family(out, "etg_device_last_seen_seconds", "gauge", "Seconds since this device's last frame or heartbeat.");
    for (const auto& [id, d] : s.devices) {
        const double age = s.now_us > d.last_seen_us ? static_cast<double>(s.now_us - d.last_seen_us) / 1e6 : 0.0;
        sample(out, "etg_device_last_seen_seconds", device_label(id), age);
    }
    family(out, "etg_sensor_value", "gauge", "Latest reading of each sensor, in its natural unit.");
    for (const auto& [id, d] : s.devices) {
        for (std::size_t sensor = 0; sensor < d.sensors.size(); ++sensor) {
            const SensorLatest& v = d.sensors[sensor];
            if (!v.seen) continue;
            sample(out, "etg_sensor_value",
                   device_label(id) + ",sensor=\"" + std::to_string(sensor) + "\",kind=\"" +
                       proto::to_string(v.kind) + "\"",
                   static_cast<double>(v.value));
        }
    }

    if (s.mqtt) {
        const MqttBridgeStats& m = *s.mqtt;
        counter(out, "etg_mqtt_published_total", "Messages published to the broker (first sends).", m.published);
        counter(out, "etg_mqtt_acked_total", "QoS 1 messages acknowledged by the broker.", m.acked);
        counter(out, "etg_mqtt_resent_total", "QoS 1 messages resent after a reconnect.", m.resent);
        counter(out, "etg_mqtt_dropped_total", "Messages dropped because the queue was full.",
                m.dropped_queue_full);
        counter(out, "etg_mqtt_reconnects_total", "Reconnects to the broker.", m.reconnects);
        family(out, "etg_mqtt_queued", "gauge", "Messages waiting to be published.");
        sample(out, "etg_mqtt_queued", "", static_cast<std::uint64_t>(m.queued));
    }
    return out;
}

// ---- HTTP server --------------------------------------------------------------

HttpServer::HttpServer(std::string bind, std::uint16_t port, Handler handler,
                       std::chrono::milliseconds min_render_interval)
    : bind_(std::move(bind)), port_(port), handler_(std::move(handler)), min_render_interval_(min_render_interval) {}

HttpServer::~HttpServer() { stop(); }

bool HttpServer::start(std::string* err) {
    auto fail = [&](const std::string& what) {
        if (err) *err = what + ": " + std::strerror(errno);
        if (listen_fd_ >= 0) ::close(listen_fd_);
        listen_fd_ = -1;
        return false;
    };
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return fail("socket");
    int one = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port_);
    if (::inet_pton(AF_INET, bind_.c_str(), &addr.sin_addr) != 1) {
        errno = EINVAL;
        return fail("metrics bind address " + bind_);
    }
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        return fail("bind " + bind_ + ":" + std::to_string(port_));
    }
    if (::listen(listen_fd_, 16) != 0) return fail("listen");
    socklen_t len = sizeof addr;
    ::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len);
    port_ = ntohs(addr.sin_port);
    thread_ = std::thread([this] { serve(); });
    return true;
}

void HttpServer::stop() {
    stop_ = true;
    if (thread_.joinable()) thread_.join();
    if (listen_fd_ >= 0) ::close(listen_fd_);
    listen_fd_ = -1;
}

void HttpServer::serve() {
    while (!stop_) {
        pollfd p{listen_fd_, POLLIN, 0};
        if (::poll(&p, 1, 200) <= 0) continue;  // wake up regularly to see stop_
        const int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) continue;
#if defined(SO_NOSIGPIPE)
        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
        handle(fd);
        ::close(fd);
    }
}

void HttpServer::handle(int fd) {
    // Read the request head, with a deadline: a client that never finishes
    // its request is dropped, not waited for.
    char buf[4096];
    std::size_t got = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kReadTimeoutMs);
    while (got < sizeof buf - 1) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline -
                                                                               std::chrono::steady_clock::now())
                              .count();
        if (left <= 0) return;
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, static_cast<int>(left)) <= 0) return;
        const ssize_t n = ::recv(fd, buf + got, sizeof buf - 1 - got, 0);
        if (n <= 0) return;
        got += static_cast<std::size_t>(n);
        buf[got] = '\0';
        if (std::strstr(buf, "\r\n\r\n") != nullptr || std::strstr(buf, "\n\n") != nullptr) break;
    }
    requests_.fetch_add(1);

    std::string status = "200 OK", type = "text/plain; version=0.0.4; charset=utf-8", body;
    const bool get = std::strncmp(buf, "GET ", 4) == 0;
    const char* path = get ? buf + 4 : "";
    auto is_path = [&](const char* p) {
        const std::size_t n = std::strlen(p);
        return std::strncmp(path, p, n) == 0 && (path[n] == ' ' || path[n] == '?');
    };
    if (!get) {
        status = "405 Method Not Allowed";
        type = "text/plain; charset=utf-8";
        body = "only GET\n";
    } else if (is_path("/metrics")) {
        const auto now = std::chrono::steady_clock::now();
        if (!have_cache_ || now - cached_at_ >= min_render_interval_) {
            cached_ = handler_();
            cached_at_ = now;
            have_cache_ = true;
            renders_.fetch_add(1);
        }
        body = cached_;
    } else if (is_path("/")) {
        type = "text/plain; charset=utf-8";
        body = "etg-collector: Prometheus metrics at /metrics\n";
    } else {
        status = "404 Not Found";
        type = "text/plain; charset=utf-8";
        body = "not found; metrics are at /metrics\n";
    }
    std::string resp = "HTTP/1.1 " + status + "\r\nContent-Type: " + type +
                       "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
    std::size_t sent = 0;
    while (sent < resp.size()) {
        pollfd p{fd, POLLOUT, 0};
        if (::poll(&p, 1, kReadTimeoutMs) <= 0) return;
        const ssize_t n = ::send(fd, resp.data() + sent, resp.size() - sent, kSendFlags);
        if (n <= 0) return;
        sent += static_cast<std::size_t>(n);
    }
}

}  // namespace etg::metrics
