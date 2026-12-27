#include "periphery/engine.hpp"

#include <utility>

#include "periphery/parse.hpp"

namespace periphery {

Engine::Engine(std::vector<std::unique_ptr<Detector>> detectors,
               AlertManager alerts, AlertSink sink)
    : detectors_(std::move(detectors)),
      alerts_(std::move(alerts)),
      sink_(std::move(sink)) {}

std::uint64_t Engine::run(FrameSource& source) {
  std::uint64_t count = 0;
  while (const auto raw = source.next()) {
    ++count;
    const auto frame = parse_mgmt(*raw);
    if (!frame) continue;
    for (const auto& detector : detectors_) {
      const auto alert = detector->on_frame(*frame);
      if (alert && alerts_.accept(*alert)) sink_(*alert);
    }
  }
  return count;
}

}  // namespace periphery
