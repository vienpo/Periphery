#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

#include "periphery/alert_manager.hpp"
#include "periphery/interfaces.hpp"

namespace periphery {

// Connects a source to the parser, detectors and alert manager.
class Engine {
 public:
  using AlertSink = std::function<void(const Alert&)>;

  Engine(std::vector<std::unique_ptr<Detector>> detectors, AlertManager alerts,
         AlertSink sink);

  // Runs until the source is empty. Returns the number of frames read.
  std::uint64_t run(FrameSource& source);

 private:
  std::vector<std::unique_ptr<Detector>> detectors_;
  AlertManager alerts_;
  AlertSink sink_;
};

}  // namespace periphery
