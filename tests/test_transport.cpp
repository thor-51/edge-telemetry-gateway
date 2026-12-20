#include <gtest/gtest.h>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "etg/cli.hpp"
#include "etg/transport.hpp"

namespace {

TEST(Socket, ClosesOnDestructionAndMoves) {
    int fds[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    {
        etg::Socket a(fds[0]);
        etg::Socket b(std::move(a));
        EXPECT_FALSE(a.valid());
        EXPECT_TRUE(b.valid());
        etg::Socket c;
        c = std::move(b);
        EXPECT_EQ(c.get(), fds[0]);
    }
    // fds[0] is closed now: the peer sees EOF.
    char buf;
    EXPECT_EQ(::read(fds[1], &buf, 1), 0);
    ::close(fds[1]);
}

TEST(Backoff, DoublesWithJitterAndCaps) {
    etg::Backoff b(100, 1000, 42);
    std::uint32_t prev_base = 100;
    for (int i = 0; i < 10; ++i) {
        const std::uint32_t d = b.next_delay_ms();
        EXPECT_GE(d, prev_base * 8 / 10);
        EXPECT_LE(d, prev_base * 12 / 10);
        prev_base = std::min<std::uint32_t>(1000, prev_base * 2);
    }
    EXPECT_EQ(b.current_ms(), 1000u);
    b.reset();
    EXPECT_EQ(b.current_ms(), 100u);
}

TEST(Transport, TcpConnectToClosedPortFailsFast) {
    // Bind a port, then close it, so nothing is listening there.
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr), 0);
    socklen_t len = sizeof addr;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    ::close(fd);

    etg::Transport t(etg::Proto::Tcp, "127.0.0.1", ntohs(addr.sin_port), 500);
    EXPECT_FALSE(t.connect());
    EXPECT_FALSE(t.connected());
    const std::uint8_t byte = 1;
    EXPECT_EQ(t.send_all(&byte, 1), etg::SendResult::Failed);
}

TEST(Transport, ParseProto) {
    etg::Proto p;
    EXPECT_TRUE(etg::parse_proto("tcp", p));
    EXPECT_EQ(p, etg::Proto::Tcp);
    EXPECT_TRUE(etg::parse_proto("udp", p));
    EXPECT_EQ(p, etg::Proto::Udp);
    EXPECT_FALSE(etg::parse_proto("sctp", p));
}

}  // namespace

// ---- Command-line arguments ---------------------------------------------------

TEST(Cli, AcceptsBothNameValueSpellings) {
    std::vector<std::string> in = {"etg-gateway", "--port=9000", "--host", "collector", "--tls-server-name=a=b",
                                   "--insecure", "-x=1", "--=odd", "plain=word"};
    std::vector<char*> raw;
    for (auto& s : in) raw.push_back(s.data());
    etg::cli::Args args(static_cast<int>(raw.size()), raw.data());
    std::vector<std::string> out(args.argv(), args.argv() + args.argc());
    const std::vector<std::string> want = {"etg-gateway", "--port", "9000", "--host", "collector",
                                           "--tls-server-name", "a=b", "--insecure", "-x=1", "--=odd", "plain=word"};
    EXPECT_EQ(out, want);
    EXPECT_EQ(args.argv()[args.argc()], nullptr) << "argv must stay null-terminated";
}
