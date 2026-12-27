#pragma once

#include <cstddef>
#include <deque>
#include <map>

#include "periphery/interfaces.hpp"

namespace periphery {

struct DeauthBurstConfig {
  std::size_t threshold = 10;
  Timestamp window = std::chrono::seconds(1);
  // Attackers choose the BSSIDs we see, so the table must be bounded.
  std::size_t max_tracked_bssids = 1024;
};

// Alerts when `threshold` deauth frames for one BSSID arrive in less than
// `window`. Fires once per burst and re-arms when the rate drops.
class DeauthBurst final : public Detector {
 public:
  // Throws std::invalid_argument if any setting is zero or negative.
  explicit DeauthBurst(DeauthBurstConfig config = {});

  std::optional<Alert> on_frame(const MgmtFrame& frame) override;
  std::size_t tracked_bssids() const { return states_.size(); }

 private:
  struct State {
    std::deque<Timestamp> recent;  // never holds more than `threshold`
    bool active = false;
  };

  void evict_oldest();

  DeauthBurstConfig config_;
  std::map<Mac, State> states_;
};

}  // namespace periphery
