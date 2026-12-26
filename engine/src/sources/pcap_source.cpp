#include "periphery/pcap_source.hpp"

#include <pcap.h>

#include <algorithm>
#include <span>
#include <stdexcept>

#include "periphery/parse.hpp"

namespace periphery {
namespace {

constexpr std::size_t kFcsLen = 4;

struct PcapCloser {
  void operator()(pcap_t* handle) const { pcap_close(handle); }
};

Timestamp to_timestamp(const timeval& tv) {
  // File contents are untrusted: clamp so the arithmetic can't overflow.
  constexpr std::int64_t kMaxSeconds = 1LL << 40;
  const std::int64_t sec =
      std::clamp<std::int64_t>(tv.tv_sec, 0, kMaxSeconds);
  return std::chrono::seconds(sec) + Timestamp(tv.tv_usec);
}

}  // namespace

struct PcapSource::Impl {
  std::unique_ptr<pcap_t, PcapCloser> handle;
  bool radiotap = false;
  std::uint64_t malformed = 0;
};

PcapSource::PcapSource(const std::string& path)
    : impl_(std::make_unique<Impl>()) {
  char error[PCAP_ERRBUF_SIZE] = {};
  impl_->handle.reset(pcap_open_offline(path.c_str(), error));
  if (!impl_->handle) {
    throw std::runtime_error("can't open capture: " + std::string(error));
  }
  const int link = pcap_datalink(impl_->handle.get());
  if (link != DLT_IEEE802_11_RADIO && link != DLT_IEEE802_11) {
    throw std::runtime_error(
        "not a monitor-mode 802.11 capture (link type " +
        std::to_string(link) + ")");
  }
  impl_->radiotap = link == DLT_IEEE802_11_RADIO;
}

PcapSource::~PcapSource() = default;

std::uint64_t PcapSource::malformed() const { return impl_->malformed; }

std::optional<RawFrame> PcapSource::next() {
  while (true) {
    pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;
    const int result = pcap_next_ex(impl_->handle.get(), &header, &data);
    if (result == PCAP_ERROR_BREAK) return std::nullopt;
    if (result != 1) {
      throw std::runtime_error("corrupt capture: " +
                               std::string(pcap_geterr(impl_->handle.get())));
    }

    std::span<const std::uint8_t> bytes(data, header->caplen);
    RawFrame frame;
    frame.ts = to_timestamp(header->ts);

    if (impl_->radiotap) {
      const auto info = parse_radiotap(bytes);
      if (!info) {
        ++impl_->malformed;
        continue;
      }
      frame.rssi_dbm = info->rssi_dbm;
      frame.channel = info->channel;
      bytes = bytes.subspan(info->header_len);
      // The checksum is only there if the whole packet was captured.
      if (info->fcs_at_end && header->caplen == header->len) {
        if (bytes.size() < kFcsLen) {
          ++impl_->malformed;
          continue;
        }
        bytes = bytes.first(bytes.size() - kFcsLen);
      }
    }
    frame.bytes.assign(bytes.begin(), bytes.end());
    return frame;
  }
}

}  // namespace periphery
