#include "periphery/parse.hpp"

#include <gtest/gtest.h>

namespace periphery {
namespace {

RawFrame deauth() {
  RawFrame raw;
  raw.ts = Timestamp(42);
  raw.bytes = {0xc0, 0x00, 0x00, 0x00,              // frame control, duration
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // destination
               0x02, 0x00, 0x00, 0x00, 0x00, 0x01,  // source
               0x02, 0x00, 0x00, 0x00, 0x00, 0x02,  // BSSID
               0x10, 0x00,                          // sequence control
               0x07, 0x00};                         // reason
  return raw;
}

TEST(ParseMgmt, ReadsDeauth) {
  const auto frame = parse_mgmt(deauth());
  ASSERT_TRUE(frame);
  EXPECT_EQ(frame->ts, Timestamp(42));
  EXPECT_EQ(to_string(frame->dst), "ff:ff:ff:ff:ff:ff");
  EXPECT_EQ(to_string(frame->src), "02:00:00:00:00:01");
  EXPECT_EQ(to_string(frame->bssid), "02:00:00:00:00:02");
  EXPECT_EQ(frame->reason, 7);
}

TEST(ParseMgmt, RejectsEveryTruncatedLength) {
  const RawFrame full = deauth();
  for (std::size_t len = 0; len < full.bytes.size(); ++len) {
    RawFrame cut = full;
    cut.bytes.resize(len);
    cut.bytes.shrink_to_fit();  // lets ASan catch any over-read
    EXPECT_FALSE(parse_mgmt(cut)) << "length " << len;
  }
}

TEST(ParseMgmt, IgnoresOtherFrames) {
  // Beacon, data, control, bad protocol version.
  constexpr std::uint8_t kFirstBytes[] = {0x80, 0x08, 0xc4, 0xc1};
  for (const std::uint8_t first : kFirstBytes) {
    RawFrame raw = deauth();
    raw.bytes[0] = first;
    EXPECT_FALSE(parse_mgmt(raw));
  }
}

TEST(ParseMgmt, HidesReasonWhenProtected) {
  RawFrame raw = deauth();
  raw.bytes[1] = 0x40;
  const auto frame = parse_mgmt(raw);
  ASSERT_TRUE(frame);
  EXPECT_FALSE(frame->reason);
}

TEST(ParseMgmt, SkipsHtControl) {
  RawFrame raw = deauth();
  raw.bytes[1] = 0x80;
  EXPECT_FALSE(parse_mgmt(raw));
  raw.bytes.insert(raw.bytes.begin() + 24, 4, 0xee);
  const auto frame = parse_mgmt(raw);
  ASSERT_TRUE(frame);
  EXPECT_EQ(frame->reason, 7);
}

TEST(ParseRadiotap, ReadsFieldsWithAlignment) {
  // Present: flags, channel, signal. One pad byte aligns the channel.
  const std::vector<std::uint8_t> data = {
      0, 0, 15, 0, 0x2a, 0, 0, 0, 0x10, 0, 0x85, 0x09, 0, 0, 0xd6};
  const auto info = parse_radiotap(data);
  ASSERT_TRUE(info);
  EXPECT_EQ(info->header_len, 15U);
  EXPECT_TRUE(info->fcs_at_end);
  EXPECT_EQ(info->channel, 6);
  EXPECT_EQ(info->rssi_dbm, -42);
}

TEST(ParseRadiotap, HandlesExtendedPresentWords) {
  const std::vector<std::uint8_t> data = {
      0, 0, 13, 0, 0x20, 0, 0, 0x80, 0, 0, 0, 0, 0xce};
  const auto info = parse_radiotap(data);
  ASSERT_TRUE(info);
  EXPECT_EQ(info->rssi_dbm, -50);
}

TEST(ParseRadiotap, RejectsBadLengths) {
  using Bytes = std::vector<std::uint8_t>;
  EXPECT_FALSE(parse_radiotap(Bytes{}));
  EXPECT_FALSE(parse_radiotap(Bytes{0, 0, 8, 0, 0, 0, 0}));
  EXPECT_FALSE(parse_radiotap(Bytes{0, 0, 7, 0, 0, 0, 0, 0}));
  EXPECT_FALSE(parse_radiotap(Bytes{0, 0, 9, 0, 0, 0, 0, 0}));
  EXPECT_FALSE(parse_radiotap(Bytes{1, 0, 8, 0, 0, 0, 0, 0}));
  // Claims a signal field, then another present word, that aren't there.
  EXPECT_FALSE(parse_radiotap(Bytes{0, 0, 8, 0, 0x20, 0, 0, 0}));
  EXPECT_FALSE(parse_radiotap(Bytes{0, 0, 8, 0, 0, 0, 0, 0x80}));
}

}  // namespace
}  // namespace periphery
