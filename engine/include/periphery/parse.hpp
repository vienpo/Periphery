#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "periphery/types.hpp"

namespace periphery {

struct RadiotapInfo {
  std::size_t header_len = 0;
  bool fcs_at_end = false;
  std::optional<std::int8_t> rssi_dbm;
  std::optional<std::uint8_t> channel;
};

// Returns nullopt if the header is malformed or runs past the buffer.
std::optional<RadiotapInfo> parse_radiotap(std::span<const std::uint8_t> data);

// Returns nullopt for anything that is not a complete deauthentication frame.
std::optional<MgmtFrame> parse_mgmt(const RawFrame& raw);

}  // namespace periphery
