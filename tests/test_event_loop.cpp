// etg::Poller: every backend in the build (poll always; epoll on Linux;
// kqueue on macOS and BSD) must behave the same.
#include <gtest/gtest.h>

#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <string>
#include <vector>

#include "etg/event_loop.hpp"

using etg::Poller;

namespace {

struct Pair {
    int a = -1, b = -1;  // write to a, watch b
    Pair() {
        int sv[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) throw std::runtime_error("socketpair");
        a = sv[0];
        b = sv[1];
    }
    ~Pair() {
        if (a >= 0) ::close(a);
        if (b >= 0) ::close(b);
    }
    Pair(const Pair&) = delete;
    Pair& operator=(const Pair&) = delete;
    void send(const char* s = "x") const { ASSERT_EQ(::write(a, s, 1), 1); }
};

class PollerTest : public ::testing::TestWithParam<Poller::Backend> {
protected:
    void SetUp() override {
        std::string err;
        p = Poller::create(GetParam(), &err);
        ASSERT_NE(p, nullptr) << err;
        ASSERT_EQ(p->backend(), GetParam());
    }
    std::unique_ptr<Poller> p;
    std::vector<Poller::Event> ev;
};

std::string backend_name(const ::testing::TestParamInfo<Poller::Backend>& info) { return Poller::name(info.param); }

}  // namespace

TEST_P(PollerTest, ReportsOnlyTheSocketThatIsReady) {
    std::vector<std::unique_ptr<Pair>> pairs;
    for (int i = 0; i < 200; ++i) {
        pairs.push_back(std::make_unique<Pair>());
        ASSERT_TRUE(p->add(pairs.back()->b, 1000 + i, false));
    }
    EXPECT_EQ(p->wait(ev, 0), 0);
    pairs[137]->send();
    ASSERT_EQ(p->wait(ev, 1000), 1);
    EXPECT_EQ(ev[0].token, 1137u);
    EXPECT_TRUE(ev[0].readable);
    EXPECT_FALSE(ev[0].writable);
}

TEST_P(PollerTest, IsLevelTriggered) {
    Pair s;
    ASSERT_TRUE(p->add(s.b, 7, false));
    s.send();
    ASSERT_EQ(p->wait(ev, 1000), 1);
    // Not read: reported again, as poll() would.
    ASSERT_EQ(p->wait(ev, 1000), 1);
    EXPECT_EQ(ev[0].token, 7u);
    char c;
    ASSERT_EQ(::read(s.b, &c, 1), 1);
    EXPECT_EQ(p->wait(ev, 0), 0);
}

TEST_P(PollerTest, WriteInterestCanBeSwitchedOnAndOff) {
    Pair s;
    ASSERT_TRUE(p->add(s.b, 3, false));
    EXPECT_EQ(p->wait(ev, 0), 0);  // writable, but nobody asked
    ASSERT_TRUE(p->set_write(s.b, 3, true));
    ASSERT_EQ(p->wait(ev, 1000), 1);
    EXPECT_TRUE(ev[0].writable);
    EXPECT_FALSE(ev[0].readable);
    ASSERT_TRUE(p->set_write(s.b, 3, false));
    EXPECT_EQ(p->wait(ev, 0), 0);
}

TEST_P(PollerTest, ReadableAndWritableAtOnceIsOneEvent) {
    Pair s;
    ASSERT_TRUE(p->add(s.b, 9, true));
    s.send();
    ASSERT_EQ(p->wait(ev, 1000), 1);
    EXPECT_EQ(ev[0].token, 9u);
    EXPECT_TRUE(ev[0].readable);
    EXPECT_TRUE(ev[0].writable);
}

TEST_P(PollerTest, PeerClosingIsReadable) {
    Pair s;
    ASSERT_TRUE(p->add(s.b, 5, false));
    ::close(s.a);
    s.a = -1;
    ASSERT_EQ(p->wait(ev, 1000), 1);
    EXPECT_TRUE(ev[0].readable);
    char c;
    EXPECT_EQ(::read(s.b, &c, 1), 0);
}

TEST_P(PollerTest, RemovedSocketsAreNotReported) {
    Pair one, two, three;
    ASSERT_TRUE(p->add(one.b, 1, false));
    ASSERT_TRUE(p->add(two.b, 2, false));
    ASSERT_TRUE(p->add(three.b, 3, false));
    p->remove(two.b);
    one.send();
    two.send();
    three.send();
    ASSERT_EQ(p->wait(ev, 1000), 2);
    for (const auto& e : ev) EXPECT_NE(e.token, 2u);
    // And the fd can be registered again, with a new token.
    ASSERT_TRUE(p->add(two.b, 22, false));
    EXPECT_EQ(p->wait(ev, 1000), 3);
}

TEST_P(PollerTest, WaitsForTheTimeoutWhenNothingIsReady) {
    Pair s;
    ASSERT_TRUE(p->add(s.b, 1, false));
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_EQ(p->wait(ev, 60), 0);
    EXPECT_GE(std::chrono::steady_clock::now() - t0, std::chrono::milliseconds(50));
}

INSTANTIATE_TEST_SUITE_P(AllBackends, PollerTest, ::testing::ValuesIn(Poller::available()), backend_name);

TEST(Poller, NamesAndParsing) {
    Poller::Backend b{};
    ASSERT_TRUE(Poller::parse("auto", &b));
    EXPECT_EQ(b, Poller::best());
    ASSERT_TRUE(Poller::parse("poll", &b));
    EXPECT_EQ(b, Poller::Backend::Poll);
    EXPECT_FALSE(Poller::parse("select", &b));
    for (const auto avail : Poller::available()) {
        ASSERT_TRUE(Poller::parse(Poller::name(avail), &b));
        EXPECT_EQ(b, avail);
    }
#if defined(__linux__)
    EXPECT_EQ(Poller::best(), Poller::Backend::Epoll);
#elif defined(__APPLE__)
    EXPECT_EQ(Poller::best(), Poller::Backend::Kqueue);
#endif
}
