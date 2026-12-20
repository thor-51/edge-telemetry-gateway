// Load generator: many simulated devices from one thread, to measure how the
// collector scales with the number of devices.
//
// Each device has its own TCP connection (or mutual TLS session, with its
// own certificate), session id, sequence numbers and seeded sensors, and
// sends real frames on a fixed schedule. Sends are spread evenly over each
// device's interval, so the load is steady rather than bursty. Each device
// keeps a small output buffer, so a slow collector shows up as back-pressure
// (counted) instead of as gaps. ACKs are read and discarded so the
// collector's sends never block. There is no retransmission: on loopback
// nothing should be lost, and the collector's missing-frame count says so.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace etg {

struct LoadGenConfig {
    std::string host = "127.0.0.1";
    std::uint16_t port = 9000;
    std::size_t devices = 100;
    std::uint16_t first_device_id = 1;  // devices get ids first, first + 1, ...
    double rate_hz = 100.0;             // readings per second, per device
    std::size_t records_per_frame = 10; // so each device sends rate_hz / records_per_frame frames a second
    double duration_s = 10.0;           // of sending, after every device has connected
    // Mutual TLS: a directory with ca.crt and device-<id>.crt / .key for
    // every device (scripts/make_certs.sh writes exactly that). Empty = plaintext.
    std::string tls_dir;
    std::string tls_server_name;        // default: host
    double connect_timeout_s = 60.0;    // for all devices together
    std::size_t max_buffered = 64 * 1024;  // per device, before it counts as stalled
};

struct LoadGenStats {
    std::size_t devices_connected = 0;
    std::size_t connect_failures = 0;
    double connect_s = 0;           // from the first connect to the last device ready
    std::uint64_t frames_sent = 0;  // fully written to the socket (or TLS)
    std::uint64_t records_sent = 0;
    std::uint64_t bytes_sent = 0;
    std::uint64_t bytes_received = 0;  // ACKs and NACKs, drained and discarded
    std::uint64_t stalled = 0;         // frames not generated because a device's buffer was full
    std::uint64_t disconnects = 0;     // connections the collector closed mid-run
    double send_s = 0;                 // length of the sending phase
};

class LoadGen {
public:
    explicit LoadGen(LoadGenConfig cfg);
    ~LoadGen();
    LoadGen(const LoadGen&) = delete;
    LoadGen& operator=(const LoadGen&) = delete;

    // Connects every device, calls on_connected (if set), then sends for
    // duration_s or until stop is set. Returns false (with err) only if no
    // device could connect or the setup is wrong.
    bool run(const std::atomic<bool>& stop, std::string* err, void (*on_connected)(const LoadGenStats&) = nullptr);
    LoadGenStats stats() const noexcept { return stats_; }

private:
    struct Device;
    bool connect_all(std::string* err);
    void send_phase(const std::atomic<bool>& stop);
    void flush(Device& d);
    void drain(Device& d, bool closing = false);

    LoadGenConfig cfg_;
    LoadGenStats stats_;
    std::unique_ptr<Device[]> devs_;
};

}  // namespace etg
