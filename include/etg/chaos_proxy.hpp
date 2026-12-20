// Chaos proxy: a relay that sits between the gateway and the collector and
// makes the network misbehave on purpose.
//
//   gateway --> [ChaosProxy] --> collector
//
// TCP: every chunk read in either direction is held for delay_ms before it is
// forwarded, and each connection is aborted with a RST after roughly
// reset_every_ms (+/-50%), so data in flight is really lost.
// UDP: datagrams from the gateway are forwarded after delay_ms, or dropped
// with probability udp_drop_rate - real loss on the path, not loss simulated
// inside the gateway.
//
// It runs in user space, so the same tests work on Linux, macOS and under
// QEMU without root (unlike tc netem). This is test infrastructure, so it
// uses the heap freely. IPv4 only.
#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

#include "etg/transport.hpp"

namespace etg {

struct ChaosConfig {
    Proto proto = Proto::Tcp;
    std::string listen_host = "127.0.0.1";
    std::uint16_t listen_port = 0;  // 0 = ephemeral (tests)
    std::string upstream_host = "127.0.0.1";  // IPv4 address or host name
    std::uint16_t upstream_port = 0;
    std::uint32_t delay_ms = 0;        // added in each direction
    std::uint32_t reset_every_ms = 0;  // TCP: abort connections after ~this long; 0 = never
    double udp_drop_rate = 0.0;        // UDP: fraction of datagrams dropped
    std::uint64_t seed = 1;
};

struct ChaosStats {
    std::uint64_t connections = 0;
    std::uint64_t resets = 0;
    std::uint64_t bytes_to_upstream = 0;
    std::uint64_t bytes_to_client = 0;
    std::uint64_t udp_forwarded = 0;
    std::uint64_t udp_dropped = 0;
};

class ChaosProxy {
public:
    explicit ChaosProxy(ChaosConfig cfg);
    ChaosProxy(const ChaosProxy&) = delete;
    ChaosProxy& operator=(const ChaosProxy&) = delete;

    bool open(std::string* err = nullptr);
    std::uint16_t port() const noexcept { return bound_port_; }

    // Relays until `stop` is set. Run it on its own thread.
    void run(const std::atomic<bool>& stop);

    ChaosStats stats() const;

private:
    void run_tcp(const std::atomic<bool>& stop);
    void run_udp(const std::atomic<bool>& stop);

    ChaosConfig cfg_;
    Socket listen_;
    std::uint16_t bound_port_ = 0;
    mutable std::mutex mu_;
    ChaosStats stats_;
};

}  // namespace etg
