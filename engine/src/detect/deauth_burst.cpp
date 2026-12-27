#include "periphery/deauth_burst.hpp"

#include <algorithm>
#include <stdexcept>

namespace periphery {

DeauthBurst::DeauthBurst(DeauthBurstConfig config) : config_(config) {
  if (config_.threshold == 0 || config_.window <= Timestamp::zero() ||
      config_.max_tracked_bssids == 0) {
    throw std::invalid_argument("deauth burst settings must be positive");
  }
}

std::optional<Alert> DeauthBurst::on_frame(const MgmtFrame& frame) {
  if (frame.subtype != MgmtSubtype::kDeauth) return std::nullopt;

  auto it = states_.find(frame.bssid);
  if (it == states_.end()) {
    if (states_.size() >= config_.max_tracked_bssids) evict_oldest();
    it = states_.try_emplace(frame.bssid).first;
  }
  State& state = it->second;

  // Captures can be slightly out of order: treat a small step back as "now".
  // A large step back means the clock changed, so old times are meaningless.
  Timestamp now = frame.ts;
  if (!state.recent.empty() && now < state.recent.back()) {
    if (state.recent.back() - now < config_.window) {
      now = state.recent.back();
    } else {
      state = State{};
    }
  }

  while (!state.recent.empty() &&
         now - state.recent.front() >= config_.window) {
    state.recent.pop_front();
  }
  if (state.recent.empty()) state.active = false;  // quiet for a full window
  if (state.recent.size() == config_.threshold) state.recent.pop_front();
  state.recent.push_back(now);

  if (state.recent.size() < config_.threshold) {
    state.active = false;
    return std::nullopt;
  }
  if (state.active) return std::nullopt;
  state.active = true;
  return Alert{now, 1, "deauth:" + to_string(frame.bssid),
               "Deauth burst detected"};
}

void DeauthBurst::evict_oldest() {
  const auto oldest = std::ranges::min_element(
      states_, {}, [](const auto& entry) { return entry.second.recent.back(); });
  states_.erase(oldest);
}

}  // namespace periphery
