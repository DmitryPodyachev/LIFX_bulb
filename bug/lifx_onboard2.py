#!/usr/bin/env python3
"""
Manual LIFX onboarding: sends SetAccessPoint (LIFX LAN message 305) to a bulb
in setup mode, bypassing the official app.

Run ONLY while this computer is connected to the bulb's own Wi-Fi
("LIFX Bulb xxxxxx") and has an IP address in 172.16.x.x.

Usage:
    python3 lifx_onboard.py "<home SSID>" [--security wpa2] [--udp-only]

The password is asked interactively (not stored in shell history).
"""
import argparse
import getpass
import socket
import ssl
import struct
import subprocess
import sys
import warnings

BULB_IP = "172.16.0.1"
PORT = 56700
MSG_SET_ACCESS_POINT = 305
IFACE_STATION = 2

SECURITY = {
    "open": 1,
    "wep": 2,
    "wpa-tkip": 3,
    "wpa-aes": 4,
    "wpa2": 5,        # WPA2 AES PSK (most home routers / phone hotspots)
    "wpa2-tkip": 6,
    "wpa2-mixed": 7,
}


def build_packet(ssid: str, password: str, security: int) -> bytes:
    payload = struct.pack(
        "<B32s64sB",
        IFACE_STATION,
        ssid.encode("utf-8")[:32],
        password.encode("utf-8")[:64],
        security,
    )
    size = 36 + len(payload)
    protocol = 1024 | (1 << 12) | (1 << 13)  # protocol 1024, addressable, tagged
    header = struct.pack(
        "<HHI8s6sBBQHH",
        size, protocol,
        0,              # source
        b"\x00" * 8,    # target (all devices)
        b"\x00" * 6,    # reserved
        0,              # flags (no ack/res required)
        0,              # sequence
        0,              # reserved
        MSG_SET_ACCESS_POINT,
        0,              # reserved
    )
    pkt = header + payload
    assert len(pkt) == size == 134, len(pkt)
    return pkt


def local_ip_in_bulb_net() -> str | None:
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr"], capture_output=True, text=True).stdout
    except FileNotFoundError:
        return None
    for line in out.splitlines():
        parts = line.split()
        if "inet" in parts:
            ip = parts[parts.index("inet") + 1].split("/")[0]
            if ip.startswith("172.16."):
                return ip
    return None


def send_tls(pkt: bytes) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Old bulb firmware speaks old TLS without RFC 5746 renegotiation support;
    # OpenSSL 3 refuses that by default (UNSAFE_LEGACY_RENEGOTIATION_DISABLED).
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        except (ValueError, AttributeError):
            pass
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    with socket.create_connection((BULB_IP, PORT), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=BULB_IP) as s:
            print(f"  TLS OK: {s.version()} {s.cipher()[0] if s.cipher() else ''}")
            s.sendall(pkt)
            # Give the bulb a moment before closing; print any reply.
            s.settimeout(3)
            try:
                reply = s.recv(1024)
                if reply:
                    rtype = struct.unpack_from("<H", reply, 32)[0] if len(reply) >= 34 else None
                    print(f"  Reply: {len(reply)} bytes, message type {rtype}")
            except (socket.timeout, ssl.SSLError, OSError):
                print("  (no reply within 3 s — normal for some firmware)")


def dump_packet(pkt: bytes, path: str) -> None:
    with open(path, "wb") as f:
        f.write(pkt)
    print(f"Packet written to {path} (contains the Wi-Fi password — delete it after use).")
    print("Plan B, send it with the openssl CLI:")
    print(f"  openssl s_client -connect {BULB_IP}:{PORT} -legacy_server_connect "
          f"-cipher 'DEFAULT:@SECLEVEL=0' -quiet < {path}")
    print("  (if it fails, add -tls1 or -tls1_2)")


def send_udp(pkt: bytes) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("", 0))  # ephemeral port: avoids "address already in use" on 56700
    for dst in (BULB_IP, "172.16.255.255", "255.255.255.255"):
        try:
            s.sendto(pkt, (dst, PORT))
            print(f"  UDP sent to {dst}:{PORT}")
        except OSError as e:
            print(f"  UDP to {dst} failed: {e}")
    s.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("ssid", help="home Wi-Fi name (2.4 GHz), exactly as shown")
    ap.add_argument("--security", default="wpa2", choices=SECURITY.keys())
    ap.add_argument("--udp-only", action="store_true")
    ap.add_argument("--dump", metavar="FILE", help="only write the packet to FILE (for openssl s_client)")
    a = ap.parse_args()

    ip = local_ip_in_bulb_net()
    if not ip:
        print("No 172.16.x.x address on this computer. Connect to 'LIFX Bulb ...' first "
              "(see `ip -4 addr`). Continuing anyway.", file=sys.stderr)
    else:
        print(f"Local IP in bulb network: {ip}")

    pwd = "" if a.security == "open" else getpass.getpass(f"Password for '{a.ssid}': ")
    pkt = build_packet(a.ssid, pwd, SECURITY[a.security])

    if a.dump:
        dump_packet(pkt, a.dump)
        return 0

    if not a.udp_only:
        print(f"Sending SetAccessPoint over TLS to {BULB_IP}:{PORT} ...")
        try:
            send_tls(pkt)
            print("Sent. Bulb should leave setup mode within ~30 s and join the network.")
            return 0
        except Exception as e:  # noqa: BLE001
            print(f"  TLS failed: {type(e).__name__}: {e}")
    print("Trying UDP (works on LIFX Original firmware) ...")
    send_udp(pkt)
    print("Sent. Check whether the 'LIFX Bulb ...' network disappears within ~30 s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
