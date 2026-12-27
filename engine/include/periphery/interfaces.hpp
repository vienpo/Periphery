#pragma once

#include <optional>

#include "periphery/types.hpp"

namespace periphery {

class FrameSource {
 public:
  virtual ~FrameSource() = default;
  // Returns nullopt when there are no more frames.
  virtual std::optional<RawFrame> next() = 0;
};

class Detector {
 public:
  virtual ~Detector() = default;
  virtual std::optional<Alert> on_frame(const MgmtFrame& frame) = 0;
};

}  // namespace periphery
