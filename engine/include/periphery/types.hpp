#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace periphery {

using Mac = std::array<std::uint8_t, 6>;

// Capture time, not wall-clock time, so replaying a file is deterministic.
using Timestamp = std::chrono::microseconds;

std::string to_string(const Mac& mac);

// One 802.11 frame with any radiotap header and FCS already removed.
struct RawFrame {
  Timestamp ts{};
  std::optional<std::int8_t> rssi_dbm;
  std::optional<std::uint8_t> channel;
  std::vector<std::uint8_t> bytes;
};

enum class MgmtSubtype : std::uint8_t { kDeauth = 12 };

struct MgmtFrame {
  Timestamp ts{};
  MgmtSubtype subtype{};
  Mac dst{};
  Mac src{};
  Mac bssid{};
  // Empty when the body is encrypted (802.11w protected frames).
  std::optional<std::uint16_t> reason;
};

struct Alert {
  Timestamp ts{};
  int priority = 0;  // 1 is most urgent
  std::string key;   // identifies the event for deduplication
  std::string text;  // short enough for one HUD line
};

}  // namespace periphery
