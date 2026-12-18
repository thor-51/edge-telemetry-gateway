#include <gtest/gtest.h>

#include <cstdint>
#include <memory>

#include "etg/retransmit_window.hpp"

namespace {

using Window = etg::RetransmitWindowN<4>;

void push(Window& w, std::uint32_t seq) {
    const std::uint8_t bytes[3] = {static_cast<std::uint8_t>(seq), 0xAB, 0xCD};
    w.push(seq, bytes, sizeof bytes, 1, false);
}

TEST(RetransmitWindow, FillsToCapacity) {
    auto w = std::make_unique<Window>();
    EXPECT_TRUE(w->empty());
    for (std::uint32_t s = 0; s < 4; ++s) push(*w, s);
    EXPECT_TRUE(w->full());
    EXPECT_EQ(w->size(), 4u);
    EXPECT_EQ(w->at(0).seq, 0u);
    EXPECT_EQ(w->at(3).seq, 3u);
    EXPECT_EQ(w->at(2).bytes[0], 2);
    EXPECT_EQ(w->at(2).len, 3);
}

TEST(RetransmitWindow, CumulativeAckReleasesOlderFrames) {
    auto w = std::make_unique<Window>();
    for (std::uint32_t s = 10; s < 14; ++s) push(*w, s);
    EXPECT_EQ(w->ack(12), 2u);  // releases 10 and 11
    EXPECT_EQ(w->size(), 2u);
    EXPECT_EQ(w->at(0).seq, 12u);
    EXPECT_EQ(w->ack(12), 0u);  // duplicate ACK
    EXPECT_EQ(w->ack(11), 0u);  // stale ACK
    EXPECT_EQ(w->ack(100), 2u); // ACK beyond the window releases everything
    EXPECT_TRUE(w->empty());
}

TEST(RetransmitWindow, ReusesSlotsAfterWrap) {
    auto w = std::make_unique<Window>();
    std::uint32_t next = 0;
    for (int round = 0; round < 10; ++round) {
        while (!w->full()) push(*w, next++);
        EXPECT_EQ(w->ack(next - 1), 3u);  // keep the newest
        EXPECT_EQ(w->at(0).seq, next - 1);
    }
}

TEST(RetransmitWindow, FindsUnackedFramesOnly) {
    auto w = std::make_unique<Window>();
    for (std::uint32_t s = 20; s < 24; ++s) push(*w, s);
    ASSERT_NE(w->find(22), nullptr);
    EXPECT_EQ(w->find(22)->bytes[0], 22);
    EXPECT_EQ(w->find(19), nullptr);  // never in the window
    w->ack(22);
    EXPECT_EQ(w->find(21), nullptr);  // released by the ACK
    EXPECT_NE(w->find(23), nullptr);
}

TEST(RetransmitWindow, HandlesSequenceWrapAround) {
    auto w = std::make_unique<Window>();
    push(*w, 0xFFFFFFFEu);
    push(*w, 0xFFFFFFFFu);
    push(*w, 0u);
    push(*w, 1u);
    EXPECT_EQ(w->ack(0u), 2u);  // 0xFFFFFFFE and 0xFFFFFFFF come before 0
    EXPECT_EQ(w->at(0).seq, 0u);
    EXPECT_EQ(w->ack(2u), 2u);
    EXPECT_TRUE(w->empty());
}

}  // namespace
