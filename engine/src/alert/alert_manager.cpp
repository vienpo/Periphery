#include "periphery/alert_manager.hpp"

namespace periphery {

AlertManager::AlertManager(Timestamp cooldown) : cooldown_(cooldown) {}

bool AlertManager::accept(const Alert& alert) {
  // Drop entries whose cooldown is over, or that a clock reset left in the
  // future. Whatever remains is still cooling down.
  std::erase_if(last_shown_, [&](const auto& entry) {
    const Timestamp age = alert.ts - entry.second;
    return age >= cooldown_ || age <= -cooldown_;
  });
  return last_shown_.try_emplace(alert.key, alert.ts).second;
}

}  // namespace periphery
