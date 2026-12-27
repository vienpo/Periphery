#include <charconv>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "periphery/deauth_burst.hpp"
#include "periphery/engine.hpp"
#include "periphery/pcap_source.hpp"

namespace {

using namespace periphery;

constexpr std::string_view kUsage =
    "Usage: periphery --pcap FILE [options]\n"
    "  --threshold N     deauth frames that count as a burst (default 10)\n"
    "  --window-ms N     burst window in milliseconds (default 1000)\n"
    "  --cooldown-ms N   minimum gap between repeat alerts (default 30000)\n";

struct Options {
  std::string pcap;
  DeauthBurstConfig burst;
  Timestamp cooldown = std::chrono::seconds(30);
};

std::optional<std::uint32_t> parse_positive(std::string_view text) {
  std::uint32_t value = 0;
  const char* end = text.data() + text.size();
  const auto [ptr, error] = std::from_chars(text.data(), end, value);
  if (error != std::errc{} || ptr != end || value == 0) return std::nullopt;
  return value;
}

std::optional<Options> parse_args(const std::vector<std::string_view>& args) {
  Options options;
  for (std::size_t i = 0; i < args.size(); i += 2) {
    if (i + 1 == args.size()) return std::nullopt;
    if (args[i] == "--pcap") {
      options.pcap = args[i + 1];
      continue;
    }
    const auto value = parse_positive(args[i + 1]);
    if (!value) return std::nullopt;
    if (args[i] == "--threshold") {
      options.burst.threshold = *value;
    } else if (args[i] == "--window-ms") {
      options.burst.window = std::chrono::milliseconds(*value);
    } else if (args[i] == "--cooldown-ms") {
      options.cooldown = std::chrono::milliseconds(*value);
    } else {
      return std::nullopt;
    }
  }
  if (options.pcap.empty()) return std::nullopt;
  return options;
}

void print_alert(const Alert& alert) {
  const auto us = alert.ts.count();
  std::printf("[%lld.%06lld] P%d %s (%s)\n",
              static_cast<long long>(us / 1'000'000),
              static_cast<long long>(us % 1'000'000), alert.priority,
              alert.text.c_str(), alert.key.c_str());
}

}  // namespace

int main(int argc, char** argv) {
  const std::vector<std::string_view> args(argv + 1, argv + argc);
  if (args.size() == 1 && args[0] == "--help") {
    std::cout << kUsage;
    return 0;
  }
  const auto options = parse_args(args);
  if (!options) {
    std::cerr << kUsage;
    return 2;
  }

  try {
    PcapSource source(options->pcap);
    std::vector<std::unique_ptr<Detector>> detectors;
    detectors.push_back(std::make_unique<DeauthBurst>(options->burst));
    Engine engine(std::move(detectors), AlertManager(options->cooldown),
                  print_alert);
    const auto frames = engine.run(source);
    std::cerr << frames << " frames read, " << source.malformed()
              << " malformed packets skipped\n";
  } catch (const std::exception& error) {
    std::cerr << "error: " << error.what() << '\n';
    return 1;
  }
  return 0;
}
