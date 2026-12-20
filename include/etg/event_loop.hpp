// Readiness notification for many sockets, with a cost that follows the
// number of ready sockets instead of the number of open ones.
//
// The collector used poll(): every wakeup rebuilt the full fd list and the
// kernel and the loop both walked every connection. bench/run_scale.py
// measured what that costs: at the same 2,000 frames/s, a frame cost 13 us
// with 10 connections and 324 us with 1,000. epoll (Linux) and kqueue
// (macOS, BSD) keep the interest set in the kernel and return only what is
// ready.
//
// All backends are level-triggered: a socket with unread data is reported
// again on the next wait, exactly as with poll(), so the code above doesn't
// have to drain sockets to EAGAIN. poll() stays as a portable fallback and
// for before/after comparisons (etg-collector --event-loop poll).
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace etg {

class Poller {
public:
    enum class Backend { Poll, Epoll, Kqueue };

    struct Event {
        std::uint64_t token = 0;  // what was registered with the fd
        bool readable = false;    // includes end of stream and errors: a read will say which
        bool writable = false;
    };

    // The fastest backend this build has: epoll on Linux, kqueue on macOS
    // and BSD, poll() elsewhere.
    static Backend best();
    // Every backend this build can create (Poll always).
    static std::vector<Backend> available();
    static const char* name(Backend b);
    // "poll", "epoll", "kqueue", or "auto" (= best()). False if unknown or
    // not in this build.
    static bool parse(const std::string& s, Backend* out);

    // nullptr (with err) if the backend isn't available or can't start.
    static std::unique_ptr<Poller> create(Backend b, std::string* err = nullptr);
    virtual ~Poller() = default;

    // Watch fd for reading, and for writing too if want_write. One
    // registration per fd; the token comes back in its events.
    virtual bool add(int fd, std::uint64_t token, bool want_write) = 0;
    // Change whether fd is watched for writing.
    virtual bool set_write(int fd, std::uint64_t token, bool want_write) = 0;
    // Stop watching fd. Call before closing it.
    virtual void remove(int fd) = 0;
    // Waits up to timeout_ms (0 = don't wait) and replaces `out` with what is
    // ready, at most one event per fd. Returns the number of events, or -1 on
    // an error other than EINTR (which returns 0).
    virtual int wait(std::vector<Event>& out, int timeout_ms) = 0;
    virtual Backend backend() const = 0;
};

}  // namespace etg
