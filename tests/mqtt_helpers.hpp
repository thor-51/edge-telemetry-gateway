// Starts a real Mosquitto broker on a free port for the lifetime of the
// object. If Mosquitto is not installed, available() is false and tests
// call GTEST_SKIP(), so a machine without a broker still passes the suite.
#pragma once

#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <string>
#include <thread>

#include "e2e_helpers.hpp"
#include "etg/mqtt.hpp"

extern char** environ;

namespace etg_test {

class Mosquitto {
public:
    Mosquitto() : Mosquitto(unused_port()) {}
    explicit Mosquitto(std::uint16_t port) : port_(port) {
        char arg0[] = "mosquitto";
        char arg1[] = "-p";
        std::string p = std::to_string(port_);
        char* argv[] = {arg0, arg1, p.data(), nullptr};
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
        posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
        const int rc = posix_spawnp(&pid_, "mosquitto", &fa, nullptr, argv, environ);
        posix_spawn_file_actions_destroy(&fa);
        if (rc != 0) {
            pid_ = -1;
            return;
        }
        // Ready once it accepts an MQTT connection.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline) {
            etg::mqtt::Client probe(config("probe"));
            if (probe.connect()) {
                probe.disconnect();
                ready_ = true;
                return;
            }
            int status = 0;
            if (::waitpid(pid_, &status, WNOHANG) == pid_) {  // exited: not installed / failed
                pid_ = -1;
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    ~Mosquitto() { stop(); }
    Mosquitto(const Mosquitto&) = delete;
    Mosquitto& operator=(const Mosquitto&) = delete;

    bool available() const { return ready_; }
    std::uint16_t port() const { return port_; }

    void stop() {
        if (pid_ > 0) {
            ::kill(pid_, SIGTERM);
            int status = 0;
            ::waitpid(pid_, &status, 0);
            pid_ = -1;
        }
        ready_ = false;
    }

    etg::mqtt::ClientConfig config(const std::string& client_id) const {
        etg::mqtt::ClientConfig c;
        c.port = port_;
        c.client_id = client_id;
        c.timeout_ms = 1000;
        return c;
    }

private:
    std::uint16_t port_;
    pid_t pid_ = -1;
    bool ready_ = false;
};

// Polls a subscriber until `want` messages have arrived (or the timeout).
inline std::vector<etg::mqtt::Message> collect(etg::mqtt::Client& sub, std::size_t want,
                                               std::chrono::milliseconds timeout) {
    std::vector<etg::mqtt::Message> got;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (got.size() < want && std::chrono::steady_clock::now() < deadline) {
        if (!sub.poll(20)) break;
        for (auto& m : sub.take_messages()) got.push_back(std::move(m));
    }
    return got;
}

}  // namespace etg_test

#define REQUIRE_MOSQUITTO(broker) \
    if (!(broker).available()) GTEST_SKIP() << "mosquitto not installed; skipping broker test"
