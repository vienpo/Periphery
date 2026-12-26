// Runs the whole pipeline on capture files.
#include <gtest/gtest.h>

#include <stdexcept>
#include <string>

#include "periphery/deauth_burst.hpp"
#include "periphery/engine.hpp"
#include "periphery/pcap_source.hpp"

namespace periphery {
namespace {

struct Result {
  std::vector<Alert> alerts;
  std::uint64_t frames = 0;
  std::uint64_t malformed = 0;
};

Result run(const std::string& name) {
  Result result;
  PcapSource source(std::string(FIXTURE_DIR) + "/" + name);
  std::vector<std::unique_ptr<Detector>> detectors;
  detectors.push_back(std::make_unique<DeauthBurst>());
  Engine engine(std::move(detectors), AlertManager(),
                [&](const Alert& alert) { result.alerts.push_back(alert); });
  result.frames = engine.run(source);
  result.malformed = source.malformed();
  return result;
}

TEST(Fixtures, BurstGivesExactlyOneAlert) {
  const auto result = run("deauth.pcap");
  ASSERT_EQ(result.alerts.size(), 1U);
  EXPECT_EQ(result.alerts[0].key, "deauth:02:00:00:00:00:01");
}

TEST(Fixtures, ReadsCapturesWithoutRadiotap) {
  const auto result = run("no_radiotap.pcap");
  EXPECT_EQ(result.frames, 20U);
  EXPECT_EQ(result.alerts.size(), 1U);
}

TEST(Fixtures, NormalTrafficIsQuiet) {
  const auto result = run("normal.pcap");
  EXPECT_GT(result.frames, 100U);
  EXPECT_TRUE(result.alerts.empty());
}

TEST(Fixtures, JustUnderThresholdIsQuiet) {
  const auto result = run("under_threshold.pcap");
  EXPECT_EQ(result.frames, 9U);
  EXPECT_TRUE(result.alerts.empty());
}

TEST(Fixtures, TruncatedFramesAreSkipped) {
  const auto result = run("truncated.pcap");
  EXPECT_GT(result.frames, 0U);
  EXPECT_GT(result.malformed, 0U);
  EXPECT_TRUE(result.alerts.empty());
}

TEST(Fixtures, MissingFileThrows) {
  EXPECT_THROW(run("nope.pcap"), std::runtime_error);
}

}  // namespace
}  // namespace periphery
