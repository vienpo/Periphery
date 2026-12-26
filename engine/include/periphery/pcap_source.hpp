#pragma once

#include <cstdint>
#include <memory>
#include <string>

#include "periphery/interfaces.hpp"

namespace periphery {

// Reads 802.11 frames, with or without radiotap headers, from a capture file.
class PcapSource final : public FrameSource {
 public:
  // Throws std::runtime_error if the file can't be opened or isn't 802.11.
  explicit PcapSource(const std::string& path);
  ~PcapSource() override;

  // Skips packets with a malformed radiotap header.
  // Throws std::runtime_error if the capture file itself is corrupt.
  std::optional<RawFrame> next() override;

  std::uint64_t malformed() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace periphery
