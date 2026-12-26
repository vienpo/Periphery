#include <algorithm>

#include "periphery/parse.hpp"

namespace periphery {
namespace {

constexpr std::size_t kHeaderLen = 24;
constexpr std::size_t kHtControlLen = 4;
constexpr std::size_t kReasonLen = 2;
constexpr std::uint8_t kFlagProtected = 0x40;
constexpr std::uint8_t kFlagHtControl = 0x80;

Mac read_mac(std::span<const std::uint8_t> bytes, std::size_t at) {
  Mac mac{};
  std::ranges::copy(bytes.subspan(at, mac.size()), mac.begin());
  return mac;
}

}  // namespace

std::string to_string(const Mac& mac) {
  constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  for (const std::uint8_t byte : mac) {
    if (!out.empty()) out += ':';
    out += kHex[byte >> 4];
    out += kHex[byte & 0x0f];
  }
  return out;
}

std::optional<MgmtFrame> parse_mgmt(const RawFrame& raw) {
  const std::span<const std::uint8_t> bytes(raw.bytes);
  if (bytes.size() < kHeaderLen) return std::nullopt;

  // Frame control: bits 0-1 version, 2-3 type, 4-7 subtype, then flags.
  const unsigned version = bytes[0] & 0x03U;
  const unsigned type = (bytes[0] >> 2) & 0x03U;
  const unsigned subtype = bytes[0] >> 4;
  const std::uint8_t flags = bytes[1];
  if (version != 0 || type != 0 ||
      subtype != static_cast<unsigned>(MgmtSubtype::kDeauth)) {
    return std::nullopt;
  }

  std::size_t body = kHeaderLen;
  if ((flags & kFlagHtControl) != 0) body += kHtControlLen;
  if (bytes.size() < body + kReasonLen) return std::nullopt;

  MgmtFrame frame;
  frame.ts = raw.ts;
  frame.subtype = MgmtSubtype::kDeauth;
  frame.dst = read_mac(bytes, 4);
  frame.src = read_mac(bytes, 10);
  frame.bssid = read_mac(bytes, 16);
  if ((flags & kFlagProtected) == 0) {
    frame.reason =
        static_cast<std::uint16_t>(bytes[body] | (bytes[body + 1] << 8));
  }
  return frame;
}

}  // namespace periphery
