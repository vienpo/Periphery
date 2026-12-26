#include "periphery/alert_manager.hpp"

#include <gtest/gtest.h>

namespace periphery {
namespace {

using std::chrono::seconds;

Alert alert(int sec, const char* key = "a") {
  return {seconds(sec), 1, key, "text"};
}

TEST(AlertManager, SuppressesRepeatsUntilCooldownEnds) {
  AlertManager manager(seconds(30));
  EXPECT_TRUE(manager.accept(alert(100)));
  EXPECT_FALSE(manager.accept(alert(129)));
  EXPECT_TRUE(manager.accept(alert(130)));
}

TEST(AlertManager, TracksKeysSeparately) {
  AlertManager manager(seconds(30));
  EXPECT_TRUE(manager.accept(alert(100, "a")));
  EXPECT_TRUE(manager.accept(alert(100, "b")));
}

TEST(AlertManager, RecoversFromClockReset) {
  AlertManager manager(seconds(30));
  EXPECT_TRUE(manager.accept(alert(1000)));
  EXPECT_TRUE(manager.accept(alert(1)));
}

}  // namespace
}  // namespace periphery
