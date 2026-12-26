#!/usr/bin/env python3
"""Write the test captures. Frames go straight to files; nothing is sent."""

from pathlib import Path

from scapy.layers.dot11 import (
    Dot11, Dot11Beacon, Dot11Deauth, Dot11Elt, RadioTap,
)
from scapy.packet import Raw
from scapy.utils import RawPcapWriter

OUT = Path(__file__).resolve().parent.parent / "engine" / "tests" / "fixtures"
START = 1_700_000_000
AP = "02:00:00:00:00:01"
CLIENT = "02:00:00:00:00:99"
BROADCAST = "ff:ff:ff:ff:ff:ff"
DLT_80211 = 105
DLT_RADIOTAP = 127


def radiotap():
    return RadioTap(present="Flags+Channel+dBm_AntSignal", Flags=0,
                    ChannelFrequency=2437, ChannelFlags=0xA0,
                    dBm_AntSignal=-42)


def deauth(offset):
    pkt = radiotap() / Dot11(type=0, subtype=12, addr1=BROADCAST, addr2=AP,
                             addr3=AP) / Dot11Deauth(reason=7)
    return bytes(pkt), START + offset


def beacon(offset):
    pkt = (radiotap()
           / Dot11(type=0, subtype=8, addr1=BROADCAST, addr2=AP, addr3=AP)
           / Dot11Beacon(cap="ESS")
           / Dot11Elt(ID="SSID", info=b"PeripheryTest"))
    return bytes(pkt), START + offset


def data(offset):
    pkt = radiotap() / Dot11(type=2, subtype=0, addr1=AP, addr2=CLIENT,
                             addr3=AP) / Raw(b"\x00" * 64)
    return bytes(pkt), START + offset


def write(name, frames, linktype=DLT_RADIOTAP):
    frames = sorted(frames, key=lambda f: f[1])
    with RawPcapWriter(str(OUT / name), linktype=linktype) as writer:
        writer.write_header(None)
        for payload, when in frames:
            sec = int(when)
            writer.write_packet(payload, sec=sec,
                                usec=round((when - sec) * 1_000_000))
    print(f"{name}: {len(frames)} packets")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    beacons = [beacon(i * 0.125) for i in range(80)]

    write("deauth.pcap", beacons + [deauth(3 + i * 0.015625)
                                    for i in range(64)])
    write("normal.pcap", beacons + [data(i * 0.0625) for i in range(160)]
          + [deauth(2), deauth(5), deauth(8)])
    write("under_threshold.pcap", [deauth(i * 0.0625) for i in range(9)])

    # The same kind of burst without radiotap headers.
    header_len = len(radiotap())
    bare = [deauth(i * 0.015625) for i in range(20)]
    write("no_radiotap.pcap", [(p[header_len:], when) for p, when in bare],
          linktype=DLT_80211)

    # Every possible cut of one deauth frame, all inside one window.
    whole, _ = deauth(0)
    write("truncated.pcap", [(whole[:n], START + n / 128)
                             for n in range(1, len(whole))])


if __name__ == "__main__":
    main()
