#include <cstddef>
#include <cstdint>
#include <span>

#include "periphery/parse.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                      std::size_t size) {
  const std::span<const std::uint8_t> bytes(data, size);
  (void)periphery::parse_radiotap(bytes);

  periphery::RawFrame raw;
  raw.bytes.assign(bytes.begin(), bytes.end());
  (void)periphery::parse_mgmt(raw);
  return 0;
}
