#include "periphery/deauth_burst.hpp"

#include <gtest/gtest.h>

#include <stdexcept>

namespace periphery {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

MgmtFrame at(Timestamp ts, std::uint8_t ap = 1) {
  MgmtFrame frame;
  frame.ts = ts;
  frame.subtype = MgmtSubtype::kDeauth;
  frame.bssid = {2, 0, 0, 0, 0, ap};
  return frame;
}

int feed(DeauthBurst& detector, Timestamp start, Timestamp gap, int count,
         std::uint8_t ap = 1) {
  int alerts = 0;
  for (int i = 0; i < count; ++i) {
    if (detector.on_frame(at(start + gap * i, ap))) ++alerts;
  }
  return alerts;
}

TEST(DeauthBurst, FiresOnTheThresholdFrame) {
  DeauthBurst detector;
  EXPECT_EQ(feed(detector, seconds(1), milliseconds(10), 9), 0);
  const auto alert = detector.on_frame(at(milliseconds(1090)));
  ASSERT_TRUE(alert);
  EXPECT_EQ(alert->text, "Deauth burst detected");
  EXPECT_EQ(alert->key, "deauth:02:00:00:00:00:01");
}

TEST(DeauthBurst, FiresOncePerBurstThenRearms) {
  DeauthBurst detector;
  EXPECT_EQ(feed(detector, seconds(1), milliseconds(10), 200), 1);
  EXPECT_EQ(feed(detector, seconds(60), milliseconds(10), 200), 1);
}

TEST(DeauthBurst, RearmsWhenThresholdIsOne) {
  DeauthBurst detector({.threshold = 1});
  EXPECT_EQ(feed(detector, seconds(1), milliseconds(10), 5), 1);
  EXPECT_EQ(feed(detector, seconds(5), milliseconds(10), 5), 1);
}

TEST(DeauthBurst, WindowEdgeIsExclusive) {
  // Ten frames spanning exactly one second don't fit in the window.
  DeauthBurst detector({.threshold = 10, .window = milliseconds(900)});
  EXPECT_EQ(feed(detector, seconds(1), milliseconds(100), 50), 0);
  DeauthBurst wider({.threshold = 10, .window = milliseconds(901)});
  EXPECT_EQ(feed(wider, seconds(1), milliseconds(100), 50), 1);
}

TEST(DeauthBurst, CountsEachBssidSeparately) {
  DeauthBurst detector;
  EXPECT_EQ(feed(detector, seconds(1), milliseconds(1), 9, 1), 0);
  EXPECT_EQ(feed(detector, seconds(1), milliseconds(1), 9, 2), 0);
}

TEST(DeauthBurst, ToleratesReorderingAndClockResets) {
  DeauthBurst detector;
  EXPECT_EQ(feed(detector, seconds(100), milliseconds(-10), 10), 1);
  EXPECT_EQ(feed(detector, seconds(5), milliseconds(10), 9), 0);
  EXPECT_TRUE(detector.on_frame(at(milliseconds(5090))));
}

TEST(DeauthBurst, BoundsMemoryUnderRandomBssids) {
  DeauthBurst detector({.max_tracked_bssids = 8});
  for (int i = 0; i < 200; ++i) {
    detector.on_frame(at(milliseconds(i), static_cast<std::uint8_t>(i)));
  }
  EXPECT_EQ(detector.tracked_bssids(), 8U);
}

TEST(DeauthBurst, RejectsInvalidSettings) {
  EXPECT_THROW(DeauthBurst({.threshold = 0}), std::invalid_argument);
  EXPECT_THROW(DeauthBurst({.window = Timestamp(0)}), std::invalid_argument);
}

}  // namespace
}  // namespace periphery
