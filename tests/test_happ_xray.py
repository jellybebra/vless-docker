"""Exercise IP-only routing with Xray; all outbounds are local blackhole sinks.

Set XRAY_BIN and XRAY_LOCATION_ASSET to run this optional integration test.
No packets are forwarded to the Internet and no real credentials are used.
"""

import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "happ"))
from happ_profile import build


@unittest.skipUnless(os.environ.get("XRAY_BIN"), "Set XRAY_BIN to test real Xray routing")
class XrayRoutingTests(unittest.TestCase):
    def test_game_and_https_routing(self):
        self.check_routing("selective", [
            ("tcp", "93.184.216.34", 9339, "proxy"),
            ("udp", "93.184.216.35", 9339, "proxy"),
            ("tcp", "192.168.1.50", 9339, "direct"),
            ("udp", "192.168.1.51", 9339, "direct"),
            ("tcp", "93.184.216.36", 9440, "direct"),
            ("udp", "93.184.216.37", 443, "block"),
            ("udp", "192.168.1.52", 443, "direct"),
            ("tcp", "93.184.216.38", 443, "direct"),
            ("tcp", "www.youtube.com", 443, "youtube-dpi"),
            ("tcp", "rr1.googlevideo.com", 443, "youtube-dpi"),
            ("udp", "rr1.googlevideo.com", 443, "block"),
        ])

    def test_all_except_ru_routing(self):
        self.check_routing("all-except-ru", [
            ("tcp", "77.88.8.8", 443, "direct"),
            ("udp", "77.88.8.8", 443, "direct"),
            ("tcp", "192.168.1.50", 9339, "direct"),
            ("udp", "192.168.1.51", 443, "direct"),
            ("tcp", "93.184.216.36", 9440, "proxy"),
            ("udp", "93.184.216.37", 443, "proxy"),
            ("udp", "93.184.216.38", 50001, "proxy"),
            ("tcp", "www.youtube.com", 443, "proxy"),
            ("udp", "rr1.googlevideo.com", 443, "proxy"),
            # Russian domains stay direct even if their CDN is abroad.
            ("tcp", "example.ru", 443, "direct"),
            ("tcp", "yandex.com", 443, "direct"),
            # A foreign domain can resolve to a Russian or private IP.
            ("tcp", "russian-happ-routing-check.com", 443, "direct"),
            ("tcp", "local-happ-routing-check.com", 443, "direct"),
            ("tcp", "foreign-happ-routing-check.com", 443, "proxy"),
            ("tcp", "cable.auth.com", 443, "direct"),
            ("tcp", "cable.ua5v.com", 443, "direct"),
            ("tcp", "app-site-association.cdn-apple.com", 443, "direct"),
            ("udp", "app-site-association.networking.apple", 443, "direct"),
            ("tcp", "other.cable.auth.com", 443, "proxy"),
            ("tcp", "apps.apple.com", 443, "direct"),
            ("tcp", "amp-api.apps.apple.com", 443, "direct"),
            ("tcp", "iosapps.itunes.apple.com", 443, "direct"),
            ("udp", "is1-ssl.mzstatic.com", 443, "direct"),
            ("tcp", "gdmf.apple.com", 443, "direct"),
            ("tcp", "mesu.apple.com", 443, "direct"),
            ("tcp", "updates.cdn-apple.com", 443, "direct"),
            ("tcp", "updates-http.cdn-apple.com", 80, "direct"),
            ("tcp", "captive.apple.com", 80, "direct"),
            ("tcp", "captive.apple.com", 443, "direct"),
            ("tcp", "account.apple.com", 443, "proxy"),
            ("tcp", "www.icloud.com", 443, "proxy"),
            ("tcp", "appleid.cdn-apple.com", 443, "proxy"),
            ("tcp", "other.captive.apple.com", 443, "proxy"),
            ("tcp", "apps.apple.com.example.org", 443, "proxy"),
            ("tcp", "gql.twitch.tv", 443, "proxy"),
            ("tcp", "usher.ttvnw.net", 443, "proxy"),
            ("tcp", "euc13.playlist.ttvnw.net", 443, "proxy"),
            ("udp", "euc13.playlist.live-video.net", 443, "proxy"),
            ("tcp", "video-weaver.fra02.hls.ttvnw.net", 443, "proxy"),
            ("tcp", "video-edge-123.fra02.abs.hls.ttvnw.net", 443, "direct"),
            ("udp", "video-edge-123.fra02.hls.live-video.net", 443, "direct"),
            ("tcp", "www.twitch.tv", 443, "proxy"),
        ])

    def test_all_routing(self):
        self.check_routing("all", [
            ("tcp", "77.88.8.8", 443, "proxy"),
            ("udp", "77.88.8.8", 443, "proxy"),
            ("tcp", "example.ru", 443, "proxy"),
            ("tcp", "yandex.com", 443, "proxy"),
            ("tcp", "russian-happ-routing-check.com", 443, "proxy"),
            ("tcp", "foreign-happ-routing-check.com", 443, "proxy"),
            ("tcp", "www.youtube.com", 443, "proxy"),
            ("udp", "rr1.googlevideo.com", 443, "proxy"),
            ("tcp", "rr2.googlevideo.com", 443, "proxy"),
            ("udp", "93.184.216.37", 443, "proxy"),
            ("udp", "93.184.216.38", 50001, "proxy"),
            ("tcp", "192.168.1.50", 9339, "direct"),
            ("udp", "192.168.1.51", 443, "direct"),
            ("tcp", "local-happ-routing-check.com", 443, "direct"),
            ("tcp", "cable.auth.com", 443, "proxy"),
        ])

    def test_all_except_ru_with_youtube_dpi_routing(self):
        self.check_routing("all-except-ru-youtube", [
            ("tcp", "77.88.8.8", 443, "direct"),
            ("udp", "77.88.8.8", 443, "block"),
            # Real Google video cache IPs from an iPhone access log. Without
            # sniffed SNI they must not bypass the QUIC block via geoip:ru.
            ("udp", "89.113.122.108", 443, "block"),
            ("udp", "128.75.235.204", 443, "block"),
            ("tcp", "89.113.122.108", 443, "direct"),
            ("udp", "89.113.122.108", 8443, "direct"),
            ("tcp", "example.ru", 443, "direct"),
            ("udp", "example.ru", 443, "direct"),
            ("tcp", "yandex.com", 443, "direct"),
            ("tcp", "russian-happ-routing-check.com", 443, "direct"),
            ("tcp", "foreign-happ-routing-check.com", 443, "proxy"),
            ("tcp", "www.youtube.com", 443, "youtube-dpi"),
            ("tcp", "rr1.googlevideo.com", 443, "youtube-dpi"),
            ("udp", "rr1.googlevideo.com", 443, "block"),
            # YouTube's Russian CDN must still use fragmentation and no QUIC.
            ("tcp", "rr2.googlevideo.com", 443, "youtube-dpi"),
            ("udp", "rr2.googlevideo.com", 443, "block"),
            ("udp", "93.184.216.37", 443, "block"),
            ("tcp", "93.184.216.37", 443, "proxy"),
            ("udp", "93.184.216.38", 50001, "proxy"),
            ("tcp", "192.168.1.50", 9339, "direct"),
            ("udp", "192.168.1.51", 443, "direct"),
            ("tcp", "local-happ-routing-check.com", 443, "direct"),
            ("tcp", "rr3.googlevideo.com", 443, "direct"),
            ("udp", "rr3.googlevideo.com", 443, "direct"),
            ("tcp", "cable.auth.com", 443, "proxy"),
        ])

    def check_routing(self, mode, cases):
        pinterest_route = "proxy" if mode == "all" else "direct"
        cases = cases + [
            ("tcp", "api.pinterest.com", 443, pinterest_route),
            ("tcp", "pin.it", 443, pinterest_route),
            ("udp", "i.pinimg.com", 443, pinterest_route),
        ]
        uri = ("vless://11111111-1111-4111-8111-111111111111@example.com:443"
               "?type=tcp&security=reality&sni=example.com"
               "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        # Xray binds both protocols; Windows can reserve a UDP port even when
        # the same TCP port is available.
        for _ in range(32):
            with socket.socket() as reservation, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
                try:
                    udp.bind(("127.0.0.1", port))
                except OSError:
                    continue
                break
        else:
            self.fail("No free local TCP/UDP port for Xray")
        with patch("happ_profile.socket.getaddrinfo", return_value=[
                (2, 1, 6, "", ("192.0.2.1", 443))]):
            config = build(uri, port=port, mode=mode)
        # Deterministic DNS without Internet access, including geo-IP fallback.
        config["dns"]["hosts"].update({
            "api.pinterest.com": "93.184.216.34", "pin.it": "93.184.216.34",
            "i.pinimg.com": "93.184.216.34",
            "www.youtube.com": "93.184.216.34",
            "rr1.googlevideo.com": "93.184.216.34",
            "rr2.googlevideo.com": "77.88.8.8",
            "rr3.googlevideo.com": "192.168.1.50",
            "example.ru": "93.184.216.34", "yandex.com": "93.184.216.34",
            "russian-happ-routing-check.com": "77.88.8.8",
            "local-happ-routing-check.com": "192.168.1.50",
            "foreign-happ-routing-check.com": "93.184.216.34",
            "cable.auth.com": "93.184.216.34",
            # Playlist routes must win even when the CDN resolves to a Russian IP.
            "gql.twitch.tv": "77.88.8.8", "usher.ttvnw.net": "77.88.8.8",
            "euc13.playlist.ttvnw.net": "77.88.8.8", "euc13.playlist.live-video.net": "77.88.8.8",
        })
        for _, host, _, _ in cases:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                config["dns"]["hosts"].setdefault(host, "93.184.216.34")
        with tempfile.TemporaryDirectory(prefix="happ-xray-") as folder:
            root = Path(folder)
            config_path = root / "config.json"
            # Validate the full generated configuration before replacing transports.
            config_path.write_text(json.dumps(config))
            validated = subprocess.run(
                [os.environ["XRAY_BIN"], "run", "-test", "-config", str(config_path)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(validated.returncode, 0, validated.stdout + validated.stderr)
            config["outbounds"] = [
                {"tag": out["tag"], "protocol": "blackhole", "settings": {}}
                for out in config["outbounds"]
            ]
            access = root / "access.log"
            config["log"] = {"access": str(access), "loglevel": "warning"}
            config_path.write_text(json.dumps(config))
            with (root / "stderr.log").open("w+") as errors:
                proc = subprocess.Popen(
                    [os.environ["XRAY_BIN"], "run", "-config", str(config_path)],
                    stdout=errors, stderr=errors)
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                                break
                        except OSError:
                            if proc.poll() is not None or time.monotonic() > deadline:
                                errors.seek(0)
                                self.fail("Xray failed to start: " + errors.read())
                            time.sleep(.05)
                    for network, address, destination_port, expected in cases:
                        with self.subTest(network=network, address=address, port=destination_port):
                            with socket.create_connection(("127.0.0.1", port), timeout=3) as control:
                                control.sendall(b"\x05\x01\x00")
                                self.assertEqual(self.read_exact(control, 2), b"\x05\x00")
                                try:
                                    target = b"\x01" + socket.inet_aton(address)
                                except OSError:
                                    hostname = address.encode("ascii")
                                    target = b"\x03" + bytes([len(hostname)]) + hostname
                                target += struct.pack("!H", destination_port)
                                command = b"\x01" if network == "tcp" else b"\x03"
                                request_target = target if network == "tcp" else b"\x01" + b"\0" * 6
                                control.sendall(b"\x05" + command + b"\x00" + request_target)
                                response = self.read_exact(control, 10)
                                self.assertEqual(response[:2], b"\x05\x00")
                                if network == "tcp":
                                    control.sendall(b"\x27\x74\x00\x00\x04\x00\x00test")
                                else:
                                    relay = (socket.inet_ntoa(response[4:8]), struct.unpack("!H", response[8:])[0])
                                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
                                        datagram.sendto(b"\x00\x00\x00" + target + b"game-packet", relay)
                                destination = f"{network}:{address}:{destination_port}"
                                deadline = time.monotonic() + 5
                                while True:
                                    lines = access.read_text() if access.exists() else ""
                                    matches = [line for line in lines.splitlines() if destination in line]
                                    if matches or time.monotonic() > deadline:
                                        break
                                    time.sleep(.05)
                                self.assertTrue(matches, "Missing routing event for " + destination)
                                self.assertTrue(any(f"socks -> {expected}" in line or
                                                    f"socks >> {expected}" in line for line in matches), matches)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)

    @staticmethod
    def read_exact(sock, count):
        result = b""
        while len(result) < count:
            chunk = sock.recv(count - len(result))
            if not chunk:
                raise AssertionError("Unexpected end of SOCKS response")
            result += chunk
        return result


if __name__ == "__main__":
    unittest.main()
