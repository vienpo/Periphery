#pragma once

#include <map>
#include <string>

#include "periphery/types.hpp"

namespace periphery {

// Suppresses repeats of the same alert key during a cooldown period.
class AlertManager {
 public:
  explicit AlertManager(Timestamp cooldown = std::chrono::seconds(30));

  // Returns true if the alert should be shown.
  bool accept(const Alert& alert);

 private:
  Timestamp cooldown_;
  std::map<std::string, Timestamp> last_shown_;
};

}  // namespace periphery
