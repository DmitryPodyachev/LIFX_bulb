#!/usr/bin/env python3
"""
lamp.py — minimal controller for an OLD-firmware LIFX bulb (2013-era "LIFX Original").

Why not lifxlan: this firmware replies only by broadcast to UDP port 56700,
ignores the sender's port/source id, expects the "site" id in the header
(bytes 16..21) and does not know newer messages such as LightSetPower (117).

Usage:
  python3 lamp.py info
  python3 lamp.py on | off
  python3 lamp.py bri 40               # brightness, %
  python3 lamp.py temp 2700 [bri%]     # white, Kelvin
  python3 lamp.py color 120 100 60     # hue°, saturation %, brightness %
  python3 lamp.py wifi "NewSSID" [--security wpa2] [--follow]
                                       # move the bulb to another Wi-Fi network
  python3 lamp.py scan                 # (re)discover the bulb, refresh the config
  python3 lamp.py ... --ip 192.168.50.101 --fade 1.5 --debug

The bulb's IP/MAC/site are cached in ~/.config/lifx-lamp.json (override with
--config). Every run reuses the cache for a fast unicast find, falls back to a
broadcast scan, and rewrites the cache when the DHCP address changes — so a
plain `python3 lamp.py on` keeps working after the router hands out a new IP.

Needs UDP port 56700 free on this computer (close the LIFX app).
"""
import argparse
import getpass
import json
import os
import socket
import struct
import subprocess
import sys
import time

PORT = 56700
GET_SERVICE, STATE_SERVICE = 2, 3
GET_HOST_FW, STATE_HOST_FW = 14, 15
GET_POWER, SET_POWER, STATE_POWER = 20, 21, 22
GET_LABEL, STATE_LABEL = 23, 25
GET_VERSION, STATE_VERSION = 32, 33
LIGHT_GET, LIGHT_SET_COLOR, LIGHT_STATE = 101, 102, 107
SET_ACCESS_POINT = 305
SECURITY = {"open": 1, "wep": 2, "wpa-tkip": 3, "wpa-aes": 4, "wpa2": 5,
            "wpa2-tkip": 6, "wpa2-mixed": 7}

DEBUG = False


def log(*a):
    if DEBUG:
        print("  [debug]", *a, file=sys.stderr)


def header(msg_type, size, mac=b"\x00" * 6, site=b"\x00" * 6, tagged=False):
    protocol = 1024 | 0x1000 | (0x2000 if tagged else 0)
    return struct.pack("<HHI6s2s6sBBQHH", size, protocol, 0, mac, b"\x00\x00",
                       site, 0, 0, 0, msg_type, 0)


def build(msg_type, payload=b"", mac=b"\x00" * 6, site=b"\x00" * 6, tagged=False):
    return header(msg_type, 36 + len(payload), mac, site, tagged) + payload


def parse(data):
    """-> (msg_type, mac, site, protocol, payload) or None"""
    if len(data) < 36:
        return None
    protocol = struct.unpack_from("<H", data, 2)[0]
    return (struct.unpack_from("<H", data, 32)[0], data[8:14], data[16:22],
            protocol, data[36:])


class Lamp:
    def __init__(self, ip=None, site=None, mac=None):
        self.ip, self.mac, self.site = ip, mac, site
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            self.s.bind(("", PORT))
        except OSError as e:
            sys.exit(f"Cannot bind UDP {PORT}: {e}. Close the LIFX app / other scripts.")

    def _targets(self):
        t = ["255.255.255.255"]
        if self.ip:
            t = [self.ip, self.ip.rsplit(".", 1)[0] + ".255"] + t
        return t

    def _send(self, pkt):
        for dst in self._targets():
            try:
                self.s.sendto(pkt, (dst, PORT))
            except OSError as e:
                log(f"send {dst}: {e}")

    def _wait(self, want, timeout):
        end = time.time() + timeout
        while time.time() < end:
            self.s.settimeout(max(0.05, end - time.time()))
            try:
                data, (src, _) = self.s.recvfrom(2048)
            except socket.timeout:
                return None
            p = parse(data)
            if not p:
                continue
            mtype, mac, site, proto, payload = p
            if not proto & 0x4000:          # our own request echoed by broadcast
                continue
            log(f"<- {src} type {mtype} mac {mac.hex(':')} site {site.hex()} "
                f"payload {payload.hex()}")
            if self.mac and mac != self.mac:
                continue
            if mtype == want:
                return src, mac, site, payload
        return None

    def discover(self, timeout=3.0):
        for _ in range(3):
            self._send(build(GET_SERVICE, tagged=True))
            r = self._wait(STATE_SERVICE, timeout / 3)
            if r:
                src, self.mac, site, payload = r
                self.ip = src            # the responder's real current IP (follows DHCP)
                if self.site is None:
                    self.site = site if site.strip(b"\x00") else b"LIFXV2"
                svc, port = struct.unpack_from("<BI", payload) if len(payload) >= 5 else (None, None)
                log(f"found {self.ip} mac {self.mac.hex(':')} site {self.site!r} "
                    f"service {svc} port {port}")
                return True
        return False

    def request(self, msg_type, want, payload=b"", tries=3, timeout=1.0):
        pkt = build(msg_type, payload, self.mac, self.site)
        for _ in range(tries):
            self._send(pkt)
            r = self._wait(want, timeout)
            if r:
                return r[3]
        return None

    def send(self, msg_type, payload=b"", repeat=2):
        pkt = build(msg_type, payload, self.mac, self.site)
        for _ in range(repeat):
            self._send(pkt)
            time.sleep(0.05)

    # --- high level ---
    def state(self):
        p = self.request(LIGHT_GET, LIGHT_STATE)
        if not p or len(p) < 12:
            return None
        h, s, b, k, _dim, power = struct.unpack_from("<HHHHhH", p)
        label = p[12:44].rstrip(b"\x00").decode(errors="replace") if len(p) >= 44 else ""
        return {"hue": h, "sat": s, "bri": b, "kelvin": k, "power": power, "label": label}

    def power(self, on: bool):
        for level in ((65535, 1) if on else (0,)):
            self.send(SET_POWER, struct.pack("<H", level))
            p = self.request(GET_POWER, STATE_POWER)
            cur = struct.unpack_from("<H", p)[0] if p else None
            log(f"power after {level}: {cur}")
            if cur is not None and (cur > 0) == on:
                return True
        return False

    def color(self, h, s, b, k, fade_ms):
        self.send(LIGHT_SET_COLOR, struct.pack("<BHHHHI", 0, h, s, b, k, fade_ms))

    def set_access_point(self, ssid, password, security):
        payload = struct.pack("<B32s64sB", 2, ssid.encode()[:32], password.encode()[:64], security)
        self.send(SET_ACCESS_POINT, payload, repeat=3)

    def still_here(self, seconds):
        """True if the bulb still answers GetService during `seconds`."""
        end = time.time() + seconds
        while time.time() < end:
            self._send(build(GET_SERVICE, tagged=True))
            if self._wait(STATE_SERVICE, 1.0):
                return True
        return False


def default_config_path():
#   base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("./")
    return os.path.join(base, "lifx-lamp.json")


def site_str(site):
    if not site:
        return None
    return site.rstrip(b"\x00").decode("ascii", "replace") or None


def site_bytes(s):
    return s.encode()[:6].ljust(6, b"\x00") if s else None


def mac_bytes(s):
    return bytes.fromhex(s.replace(":", "")) if s else None


def load_config(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_config_if_changed(path, lamp, old):
    cur = {"ip": lamp.ip,
           "mac": lamp.mac.hex(":") if lamp.mac else None,
           "site": site_str(lamp.site)}
    if cur == {k: old.get(k) for k in cur}:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(cur, f, indent=2)
        if old.get("ip") and old["ip"] != cur["ip"]:
            print(f"  (config: IP {old['ip']} -> {cur['ip']}, updated {path})")
        elif not old:
            print(f"  (config saved: {path})")
        else:
            log(f"config updated: {path}")
    except OSError as e:
        log(f"config save failed: {e}")


def pct(v):
    return max(0, min(65535, int(float(v) / 100 * 65535)))


def show(st):
    print(f"  label: {st['label'] or '-'}\n  power: {'on' if st['power'] else 'off'} ({st['power']})\n"
          f"  hue: {st['hue'] * 360 / 65535:.0f}°  sat: {st['sat'] * 100 / 65535:.0f}%  "
          f"bri: {st['bri'] * 100 / 65535:.0f}%  kelvin: {st['kelvin']}")


def nmcli_connect(ssid, password):
    """Switch this computer to `ssid`: saved profile first, then with password."""
    for cmd in (["nmcli", "con", "up", "id", ssid],
                ["nmcli", "dev", "wifi", "connect", ssid] + (["password", password] if password else [])):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            return True
        log(f"{cmd[:4]}: {r.stderr.strip()}")
    return False


def move_wifi(lamp, a):
    if not a.args:
        sys.exit('Usage: lamp.py wifi "SSID" [--security wpa2] [--follow]')
    ssid = a.args[0]
    pwd = "" if a.security == "open" else getpass.getpass(f"Password for '{ssid}': ")
    print(f"Sending SetAccessPoint ('{ssid}', {a.security}) to {lamp.ip} over UDP ...")
    lamp.set_access_point(ssid, pwd, SECURITY[a.security])
    time.sleep(3)
    if lamp.still_here(15):
        print("  Bulb still answers on this network: firmware ignored the command over UDP.\n"
              "  Fallback: reset the bulb (5x off/on) and run lifx_onboard.py with the new SSID.")
        return
    print("  Bulb left this network.")
    if not a.follow:
        print(f"  Connect this computer to '{ssid}' and run: python3 lamp.py info")
        return
    print(f"  Switching this computer to '{ssid}' (nmcli) ...")
    if not nmcli_connect(ssid, pwd):
        print("  nmcli failed — connect manually, then: python3 lamp.py info")
        return
    time.sleep(5)
    lamp.s.close()
    new = Lamp(None, lamp.site)
    for _ in range(4):
        if new.discover():
            print(f"  Found on '{ssid}': {new.ip}  mac {new.mac.hex(':')}")
            return
        time.sleep(5)
    print("  Not found yet. If it never appears: wrong password/security, or 5 GHz-only network.\n"
          "  Recovery: reset the bulb (5x off/on) and run lifx_onboard.py.")


def main():
    global DEBUG
    ap = argparse.ArgumentParser(description="Old-firmware LIFX controller")
    ap.add_argument("cmd", choices=["info", "on", "off", "bri", "temp", "color", "wifi", "scan"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--ip", help="bulb IP (default: cached, then broadcast)")
    ap.add_argument("--site", help="override site id, e.g. LIFXV2")
    ap.add_argument("--config", default=default_config_path(), help="config file path")
    ap.add_argument("--fade", type=float, default=0.5, help="transition, seconds")
    ap.add_argument("--security", default="wpa2", choices=SECURITY.keys(), help="for wifi")
    ap.add_argument("--follow", action="store_true",
                    help="for wifi: switch this computer to the new network (nmcli) and find the bulb")
    ap.add_argument("--debug", action="store_true")
    a = ap.parse_args()
    DEBUG = a.debug
    cfg = load_config(a.config)

    if a.cmd == "scan":                       # fresh, unfiltered search; rewrite config
        lamp = Lamp()
        if not lamp.discover(timeout=4.0):
            sys.exit("No bulb found on this network (port 56700 free? same Wi-Fi?).")
        print(f"Found {lamp.ip}  mac {lamp.mac.hex(':')}  site {site_str(lamp.site)!r}")
        save_config_if_changed(a.config, lamp, cfg)
        st = lamp.state()
        if st:
            show(st)
        return

    lamp = Lamp(a.ip or cfg.get("ip"),
                site_bytes(a.site) or site_bytes(cfg.get("site")),
                mac_bytes(cfg.get("mac")) if not a.ip else None)
    if not lamp.discover():
        sys.exit("Bulb not found. Try `lamp.py scan`. Same Wi-Fi? Port 56700 free?")
    save_config_if_changed(a.config, lamp, cfg)
    print(f"Bulb {lamp.ip}  mac {lamp.mac.hex(':')}  site {site_str(lamp.site)!r}")
    fade = int(a.fade * 1000)

    if a.cmd == "info":
        st = lamp.state()
        if st:
            show(st)
        else:
            print("  no LightState reply — try --debug, or --site LIFXV2")
        v = lamp.request(GET_VERSION, STATE_VERSION)
        if v and len(v) >= 12:
            print("  vendor/product/version: %d/%d/%d" % struct.unpack_from("<III", v))
        fw = lamp.request(GET_HOST_FW, STATE_HOST_FW)
        if fw and len(fw) >= 20:
            ver = struct.unpack_from("<I", fw, 16)[0]
            print(f"  host firmware: {ver >> 16}.{ver & 0xFFFF} (raw {ver})")
        return

    if a.cmd == "wifi":
        return move_wifi(lamp, a)

    if a.cmd in ("on", "off"):
        ok = lamp.power(a.cmd == "on")
        print("  OK" if ok else "  sent, but state not confirmed (try --debug)")
        return

    st = lamp.state() or {"hue": 0, "sat": 0, "bri": 65535, "kelvin": 3500, "power": 0}
    if not st.get("power"):
        lamp.power(True)
    if a.cmd == "bri":
        lamp.color(st["hue"], st["sat"], pct(a.args[0]), st["kelvin"], fade)
    elif a.cmd == "temp":
        k = int(a.args[0])
        b = pct(a.args[1]) if len(a.args) > 1 else st["bri"]
        lamp.color(st["hue"], 0, b, k, fade)
    elif a.cmd == "color":
        h = int(float(a.args[0]) / 360 * 65535) % 65536
        s, b = pct(a.args[1]), pct(a.args[2])
        k = int(a.args[3]) if len(a.args) > 3 else 3500
        lamp.color(h, s, b, k, fade)
    time.sleep(0.3)
    new = lamp.state()
    if new:
        show(new)


if __name__ == "__main__":
    main()
