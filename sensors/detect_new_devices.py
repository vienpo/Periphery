"""
Periphery - New device detector

Watches the local network for devices it hasn't seen before and sends a
"new_device" alert to the ESP32 display.

How it works:
  - Sniffs ARP and DHCP broadcasts. Every device sends these when it joins a
    network or looks for another device, and they carry the sender's MAC address.
  - Keeps a list of known MAC addresses in known_devices.json.
  - On the very first run, it scans the network with ARP (arping) so devices that
    are already connected count as "known" instead of all alerting at once.
  - When an unknown MAC shows up, it looks up the manufacturer and sends an alert.

Run (needs sudo because sniffing requires admin rights):
    sudo .venv/bin/python sensors/detect_new_devices.py --host 192.168.4.50

Options:
    --host     IP of the ESP32 display (shown on its screen). Default: periphery.local
    --iface    Network interface to sniff. Default: en0 (Mac Wi-Fi)
    --subnet   Range to scan on first run. Default: your IP's /24, e.g. 192.168.4.0/24
    --rescan   Ignore the saved list and scan the network again

Stop with Ctrl + C.
"""

import argparse
import json
import os
import queue
import threading
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from scapy.all import (
    ARP, DHCP, Ether, arping, conf, get_if_addr, get_if_hwaddr, sniff,
)

# Saved next to this script. Listed in .gitignore (contains real MAC addresses).
KNOWN_FILE = Path(__file__).with_name("known_devices.json")

# Traffic to ignore: empty and broadcast addresses aren't real devices.
IGNORED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


# ---------------------------------------------------------------------------
# Known-device storage
# ---------------------------------------------------------------------------

def load_known():
    """Return the saved devices as {mac: info}, or None if there's no file yet."""
    if not KNOWN_FILE.exists():
        return None
    with open(KNOWN_FILE) as f:
        return json.load(f)


def save_known(known):
    """Write to a temp file first, then swap it in, so a crash can't corrupt the list."""
    tmp = KNOWN_FILE.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(known, f, indent=2, sort_keys=True)
    os.replace(tmp, KNOWN_FILE)


# ---------------------------------------------------------------------------
# Device details
# ---------------------------------------------------------------------------

def is_private_mac(mac):
    """
    Phones and laptops often use a random "private" MAC per network.
    Those have the locally-administered bit set, which shows up as the second
    hex character being 2, 6, A, or E. They never match a manufacturer.
    """
    return mac[1].lower() in "26ae"


def vendor_for(mac):
    if is_private_mac(mac):
        return "Private MAC"
    vendor = conf.manufdb._get_manuf(mac)
    if not vendor or vendor == mac:  # Scapy returns the MAC itself when it has no match
        return "Unknown vendor"
    return vendor


def dhcp_hostname(pkt):
    """DHCP requests often include the device's name, e.g. 'Matts-iPad'."""
    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and opt[0] == "hostname":
            name = opt[1]
            return name.decode(errors="ignore") if isinstance(name, bytes) else str(name)
    return None


def dhcp_message_type(pkt):
    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and opt[0] == "message-type":
            return opt[1]
    return None


# ---------------------------------------------------------------------------
# Sending alerts (in a background thread so slow Wi-Fi doesn't block sniffing)
# ---------------------------------------------------------------------------

class AlertSender:
    def __init__(self, host):
        self.url = f"http://{host}/alert"
        self.queue = queue.Queue()
        threading.Thread(target=self._run, daemon=True).start()

    def send(self, alert):
        self.queue.put(alert)

    def _run(self):
        while True:
            alert = self.queue.get()
            body = json.dumps(alert).encode("utf-8")
            req = urllib.request.Request(
                self.url, data=body,
                headers={"Content-Type": "application/json"}, method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=5).close()
                print(f"   -> sent to display: {alert['msg']}")
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                print(f"   !! couldn't reach display at {self.url} ({e})")


# ---------------------------------------------------------------------------
# The detector
# ---------------------------------------------------------------------------

class NewDeviceDetector:
    def __init__(self, known, own_mac, sender):
        self.known = known
        self.own_mac = own_mac.lower()
        self.sender = sender
        self.lock = threading.Lock()

    def handle_packet(self, pkt):
        """Called by sniff() for every ARP/DHCP packet."""
        mac = ip = hostname = None

        if pkt.haslayer(ARP):
            mac = pkt[ARP].hwsrc
            ip = pkt[ARP].psrc

        elif pkt.haslayer(DHCP) and pkt.haslayer(Ether):
            # Only look at messages a device sends when joining:
            # 1 = DISCOVER, 3 = REQUEST. (Replies come from the router.)
            if dhcp_message_type(pkt) not in (1, 3):
                return
            mac = pkt[Ether].src
            hostname = dhcp_hostname(pkt)

        if not mac:
            return
        mac = mac.lower()
        if mac in IGNORED_MACS or mac == self.own_mac:
            return

        with self.lock:
            if mac in self.known:
                # Keep the latest IP/hostname up to date for known devices.
                if ip and ip != "0.0.0.0":
                    self.known[mac]["ip"] = ip
                if hostname:
                    self.known[mac]["hostname"] = hostname
                return

            # New device. Record it BEFORE alerting, so a burst of packets
            # from the same device only produces one alert.
            vendor = vendor_for(mac)
            self.known[mac] = {
                "vendor": vendor,
                "ip": ip if ip and ip != "0.0.0.0" else None,
                "hostname": hostname,
                "first_seen": datetime.now().isoformat(timespec="seconds"),
            }
            save_known(self.known)

        self.alert_new_device(mac, vendor, ip, hostname)

    def alert_new_device(self, mac, vendor, ip, hostname):
        label = hostname or vendor
        where = ip if ip and ip != "0.0.0.0" else "no IP yet"
        # Keep it short: the display fits about 4 lines of 21 characters.
        msg = f"New device: {label[:24]} {where}"

        print(f"[NEW] {mac}  vendor={vendor}  ip={where}  hostname={hostname}")
        self.sender.send({
            "severity": "medium",
            "type": "new_device",
            "msg": msg,
            "mac": mac,
            "vendor": vendor,
            "ip": ip,
            "hostname": hostname,
        })


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------

def default_subnet(own_ip):
    parts = own_ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


def initial_scan(subnet, iface, own_mac):
    """Find devices already on the network so they don't all alert at once."""
    print(f"First run: scanning {subnet} for devices already connected...")
    answered, _ = arping(subnet, iface=iface, timeout=3, verbose=False)
    known = {}
    now = datetime.now().isoformat(timespec="seconds")
    for _, reply in answered:
        mac = reply[ARP].hwsrc.lower()
        if mac == own_mac:
            continue
        known[mac] = {
            "vendor": vendor_for(mac),
            "ip": reply[ARP].psrc,
            "hostname": None,
            "first_seen": now,
        }
        print(f"   known: {mac}  {reply[ARP].psrc}  {known[mac]['vendor']}")
    print(f"Found {len(known)} device(s). These won't trigger alerts.\n")
    return known


def main():
    parser = argparse.ArgumentParser(description="Periphery new device detector")
    parser.add_argument("--host", default="periphery.local", help="ESP32 display IP")
    parser.add_argument("--iface", default="en0", help="interface to sniff (Mac Wi-Fi = en0)")
    parser.add_argument("--subnet", help="range to scan on first run, e.g. 192.168.4.0/24")
    parser.add_argument("--rescan", action="store_true", help="rebuild the known-device list")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("Sniffing needs admin rights. Run with sudo:")
        print("    sudo .venv/bin/python sensors/detect_new_devices.py --host <display IP>")
        return

    own_ip = get_if_addr(args.iface)
    own_mac = get_if_hwaddr(args.iface).lower()
    print(f"Watching {args.iface}  (this Mac: {own_ip}, {own_mac})")

    known = None if args.rescan else load_known()
    if known is None:
        known = initial_scan(args.subnet or default_subnet(own_ip), args.iface, own_mac)
        save_known(known)
    else:
        print(f"Loaded {len(known)} known device(s) from {KNOWN_FILE.name}")

    detector = NewDeviceDetector(known, own_mac, AlertSender(args.host))

    print("Listening for new devices (Ctrl + C to stop)...\n")
    try:
        sniff(
            iface=args.iface,
            filter="arp or (udp and (port 67 or port 68))",
            prn=detector.handle_packet,
            store=False,
        )
    except KeyboardInterrupt:
        pass
    print("\nStopped.")


if __name__ == "__main__":
    main()
