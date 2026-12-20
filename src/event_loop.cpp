#include "etg/event_loop.hpp"

#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <unordered_map>

#if defined(__linux__)
#define ETG_HAVE_EPOLL 1
#include <sys/epoll.h>
#endif
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define ETG_HAVE_KQUEUE 1
#include <sys/event.h>
#endif

namespace etg {

namespace {

// Events returned per wait. More than this can be ready; being
// level-triggered, the rest come back on the next wait.
constexpr int kMaxEvents = 1024;

std::string sys_error(const char* what) { return std::string(what) + ": " + std::strerror(errno); }

class PollPoller final : public Poller {
public:
    bool add(int fd, std::uint64_t token, bool want_write) override {
        if (index_.count(fd) != 0) return false;
        index_[fd] = fds_.size();
        fds_.push_back({fd, static_cast<short>(POLLIN | (want_write ? POLLOUT : 0)), 0});
        tokens_.push_back(token);
        return true;
    }
    bool set_write(int fd, std::uint64_t token, bool want_write) override {
        const auto it = index_.find(fd);
        if (it == index_.end()) return false;
        fds_[it->second].events = static_cast<short>(POLLIN | (want_write ? POLLOUT : 0));
        tokens_[it->second] = token;
        return true;
    }
    void remove(int fd) override {
        const auto it = index_.find(fd);
        if (it == index_.end()) return;
        const std::size_t i = it->second;
        const std::size_t last = fds_.size() - 1;
        if (i != last) {
            fds_[i] = fds_[last];
            tokens_[i] = tokens_[last];
            index_[fds_[i].fd] = i;
        }
        fds_.pop_back();
        tokens_.pop_back();
        index_.erase(it);
    }
    int wait(std::vector<Event>& out, int timeout_ms) override {
        out.clear();
        const int rc = ::poll(fds_.data(), fds_.size(), timeout_ms);
        if (rc < 0) return errno == EINTR ? 0 : -1;
        for (std::size_t i = 0; i < fds_.size() && out.size() < static_cast<std::size_t>(rc); ++i) {
            const short r = fds_[i].revents;
            if (r == 0) continue;
            Event e;
            e.token = tokens_[i];
            e.readable = (r & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0;
            e.writable = (r & POLLOUT) != 0;
            out.push_back(e);
        }
        return static_cast<int>(out.size());
    }
    Backend backend() const override { return Backend::Poll; }

private:
    std::vector<pollfd> fds_;
    std::vector<std::uint64_t> tokens_;
    std::unordered_map<int, std::size_t> index_;
};

#if defined(ETG_HAVE_EPOLL)
class EpollPoller final : public Poller {
public:
    explicit EpollPoller(int epfd) : ep_(epfd) {}
    ~EpollPoller() override { ::close(ep_); }
    bool add(int fd, std::uint64_t token, bool want_write) override { return ctl(EPOLL_CTL_ADD, fd, token, want_write); }
    bool set_write(int fd, std::uint64_t token, bool want_write) override {
        return ctl(EPOLL_CTL_MOD, fd, token, want_write);
    }
    void remove(int fd) override { ::epoll_ctl(ep_, EPOLL_CTL_DEL, fd, nullptr); }
    int wait(std::vector<Event>& out, int timeout_ms) override {
        out.clear();
        const int n = ::epoll_wait(ep_, evs_, kMaxEvents, timeout_ms);
        if (n < 0) return errno == EINTR ? 0 : -1;
        for (int i = 0; i < n; ++i) {
            Event e;
            e.token = evs_[i].data.u64;
            e.readable = (evs_[i].events & (EPOLLIN | EPOLLHUP | EPOLLERR | EPOLLRDHUP)) != 0;
            e.writable = (evs_[i].events & EPOLLOUT) != 0;
            out.push_back(e);
        }
        return n;
    }
    Backend backend() const override { return Backend::Epoll; }

private:
    bool ctl(int op, int fd, std::uint64_t token, bool want_write) {
        epoll_event ev{};
        ev.events = EPOLLIN | EPOLLRDHUP | (want_write ? EPOLLOUT : 0u);
        ev.data.u64 = token;
        return ::epoll_ctl(ep_, op, fd, &ev) == 0;
    }
    int ep_;
    epoll_event evs_[kMaxEvents];
};
#endif

#if defined(ETG_HAVE_KQUEUE)
// kqueue has one filter per direction. Both are registered up front and the
// write filter is enabled or disabled, so set_write never has to know
// whether a filter exists. A socket ready both ways yields two kevents;
// they are merged into one Event by sorting the kernel's array in place,
// so wait() allocates nothing (NoAlloc.PollerWaitDoesNotAllocate).
class KqueuePoller final : public Poller {
public:
    explicit KqueuePoller(int kq) : kq_(kq) {}
    ~KqueuePoller() override { ::close(kq_); }
    bool add(int fd, std::uint64_t token, bool want_write) override {
        struct kevent ch[2];
        EV_SET(&ch[0], static_cast<uintptr_t>(fd), EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, udata(token));
        EV_SET(&ch[1], static_cast<uintptr_t>(fd), EVFILT_WRITE, EV_ADD | (want_write ? EV_ENABLE : EV_DISABLE), 0,
               0, udata(token));
        return ::kevent(kq_, ch, 2, nullptr, 0, nullptr) == 0;
    }
    bool set_write(int fd, std::uint64_t token, bool want_write) override {
        struct kevent ch;
        EV_SET(&ch, static_cast<uintptr_t>(fd), EVFILT_WRITE, want_write ? EV_ENABLE : EV_DISABLE, 0, 0,
               udata(token));
        return ::kevent(kq_, &ch, 1, nullptr, 0, nullptr) == 0;
    }
    void remove(int fd) override {
        // Closing the fd removes its filters too; this makes it explicit and
        // covers an fd that stays open. Errors (already gone) don't matter.
        struct kevent ch[2];
        EV_SET(&ch[0], static_cast<uintptr_t>(fd), EVFILT_READ, EV_DELETE, 0, 0, nullptr);
        EV_SET(&ch[1], static_cast<uintptr_t>(fd), EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
        for (auto& c : ch) ::kevent(kq_, &c, 1, nullptr, 0, nullptr);
    }
    int wait(std::vector<Event>& out, int timeout_ms) override {
        out.clear();
        timespec ts{timeout_ms / 1000, static_cast<long>(timeout_ms % 1000) * 1000000L};
        const int n = ::kevent(kq_, nullptr, 0, evs_, kMaxEvents, timeout_ms < 0 ? nullptr : &ts);
        if (n < 0) return errno == EINTR ? 0 : -1;
        std::sort(evs_, evs_ + n, [](const struct kevent& a, const struct kevent& b) { return a.ident < b.ident; });
        for (int i = 0; i < n; ++i) {
            if (i == 0 || evs_[i].ident != evs_[i - 1].ident) {
                Event e;
                e.token = reinterpret_cast<std::uintptr_t>(evs_[i].udata);
                out.push_back(e);
            }
            Event& e = out.back();
            // EV_EOF and EV_ERROR show up as "readable": the read reports them.
            if (evs_[i].filter == EVFILT_READ || (evs_[i].flags & EV_ERROR)) e.readable = true;
            if (evs_[i].filter == EVFILT_WRITE) e.writable = true;
        }
        return static_cast<int>(out.size());
    }
    Backend backend() const override { return Backend::Kqueue; }

private:
    static void* udata(std::uint64_t token) { return reinterpret_cast<void*>(static_cast<std::uintptr_t>(token)); }
    int kq_;
    struct kevent evs_[kMaxEvents];
};
#endif

}  // namespace

Poller::Backend Poller::best() {
#if defined(ETG_HAVE_EPOLL)
    return Backend::Epoll;
#elif defined(ETG_HAVE_KQUEUE)
    return Backend::Kqueue;
#else
    return Backend::Poll;
#endif
}

std::vector<Poller::Backend> Poller::available() {
    std::vector<Backend> v{Backend::Poll};
#if defined(ETG_HAVE_EPOLL)
    v.push_back(Backend::Epoll);
#endif
#if defined(ETG_HAVE_KQUEUE)
    v.push_back(Backend::Kqueue);
#endif
    return v;
}

const char* Poller::name(Backend b) {
    switch (b) {
        case Backend::Poll: return "poll";
        case Backend::Epoll: return "epoll";
        case Backend::Kqueue: return "kqueue";
    }
    return "?";
}

bool Poller::parse(const std::string& s, Backend* out) {
    if (s == "auto") {
        *out = best();
        return true;
    }
    for (const Backend b : available()) {
        if (s == name(b)) {
            *out = b;
            return true;
        }
    }
    return false;
}

std::unique_ptr<Poller> Poller::create(Backend b, std::string* err) {
    switch (b) {
        case Backend::Poll: return std::make_unique<PollPoller>();
        case Backend::Epoll:
#if defined(ETG_HAVE_EPOLL)
        {
            const int fd = ::epoll_create1(EPOLL_CLOEXEC);
            if (fd < 0) {
                if (err) *err = sys_error("epoll_create1");
                return nullptr;
            }
            return std::make_unique<EpollPoller>(fd);
        }
#else
            break;
#endif
        case Backend::Kqueue:
#if defined(ETG_HAVE_KQUEUE)
        {
            const int fd = ::kqueue();
            if (fd < 0) {
                if (err) *err = sys_error("kqueue");
                return nullptr;
            }
            return std::make_unique<KqueuePoller>(fd);
        }
#else
            break;
#endif
    }
    if (err) *err = std::string(name(b)) + " is not available in this build";
    return nullptr;
}

}  // namespace etg
