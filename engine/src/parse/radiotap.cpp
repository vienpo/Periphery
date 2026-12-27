#include "periphery/parse.hpp"

namespace periphery {
namespace {

std::uint16_t le16(std::span<const std::uint8_t> d, std::size_t at) {
  return static_cast<std::uint16_t>(d[at] | (d[at + 1] << 8));
}

std::uint32_t le32(std::span<const std::uint8_t> d, std::size_t at) {
  return static_cast<std::uint32_t>(le16(d, at)) |
         (static_cast<std::uint32_t>(le16(d, at + 2)) << 16);
}

std::optional<std::uint8_t> channel_from_mhz(unsigned mhz) {
  if (mhz == 2484) return std::uint8_t{14};
  if (mhz >= 2412 && mhz <= 2472) {
    return static_cast<std::uint8_t>((mhz - 2407) / 5);
  }
  if (mhz >= 5180 && mhz <= 5885) {
    return static_cast<std::uint8_t>((mhz - 5000) / 5);
  }
  if (mhz >= 5955 && mhz <= 7115) {
    return static_cast<std::uint8_t>((mhz - 5950) / 5);
  }
  return std::nullopt;
}

}  // namespace

std::optional<RadiotapInfo> parse_radiotap(std::span<const std::uint8_t> data) {
  constexpr std::size_t kFixedLen = 8;
  constexpr std::uint32_t kMorePresentWords = 1U << 31;

  if (data.size() < kFixedLen || data[0] != 0) return std::nullopt;
  const std::size_t header_len = le16(data, 2);
  if (header_len < kFixedLen || header_len > data.size()) return std::nullopt;
  const auto header = data.first(header_len);

  // Fields start after a chain of one or more 32-bit "present" words.
  const std::uint32_t present = le32(header, 4);
  std::size_t pos = kFixedLen;
  for (std::uint32_t word = present; (word & kMorePresentWords) != 0;) {
    if (header.size() - pos < 4) return std::nullopt;
    word = le32(header, pos);
    pos += 4;
  }

  // Fields are packed in bit order. We only need bits 0 to 5.
  struct Field {
    std::size_t size;
    std::size_t align;
  };
  constexpr Field kFields[] = {
      {8, 8},  // 0: TSFT
      {1, 1},  // 1: flags
      {1, 1},  // 2: rate
      {4, 2},  // 3: channel frequency, channel flags
      {2, 1},  // 4: FHSS
      {1, 1},  // 5: antenna signal, dBm
  };

  RadiotapInfo info;
  info.header_len = header_len;
  for (unsigned bit = 0; bit < std::size(kFields); ++bit) {
    if ((present & (1U << bit)) == 0) continue;
    const auto [size, align] = kFields[bit];
    pos = (pos + align - 1) / align * align;
    if (pos > header.size() || header.size() - pos < size) return std::nullopt;
    if (bit == 1) info.fcs_at_end = (header[pos] & 0x10) != 0;
    if (bit == 3) info.channel = channel_from_mhz(le16(header, pos));
    if (bit == 5) info.rssi_dbm = static_cast<std::int8_t>(header[pos]);
    pos += size;
  }
  return info;
}

}  // namespace periphery
