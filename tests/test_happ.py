import base64
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import socket
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "happ"))
from server import Server, MAX_SUBSCRIPTION_BYTES, MAX_PROFILES, convert, routing_header, routing_version

REMOTE_DNS = [
    {"address": f"https://{ip}/dns-query", "tag": "remote-dns", "timeoutMs": 1800}
    for ip in ("1.1.1.1", "8.8.8.8")
]


def uri(client="11111111-1111-4111-8111-111111111111", host="example.com", name="Server"):
    return (f"vless://{client}@{host}:443?type=tcp&security=reality"
            "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234"
            f"&sni=example.com&fp=firefox#{name}")


class Upstream(BaseHTTPRequestHandler):
    body = uri().encode()
    status = 200
    calls = []
    headers_to_send = {}
    required_host = None

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.calls.append(self.path)
        self.send_response(403 if self.required_host and self.headers.get("Host") != self.required_host
                           else self.status)
        for key, value in self.headers_to_send.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(self.body)


class SubscriptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        cls.adapter = Server(("127.0.0.1", 0),
                             f"http://127.0.0.1:{cls.upstream.server_port}/sub/")
        cls.threads = [threading.Thread(target=s.serve_forever, daemon=True)
                       for s in (cls.upstream, cls.adapter)]
        for thread in cls.threads:
            thread.start()
        cls.base = f"http://127.0.0.1:{cls.adapter.server_port}"

    @classmethod
    def tearDownClass(cls):
        for server in (cls.adapter, cls.upstream):
            server.shutdown()
            server.server_close()
        for thread in cls.threads:
            thread.join()

    def test_setup_ip_profiles(self):
        found = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.15", 443))]
        with patch("socket.getaddrinfo", return_value=found):
            profiles = json.loads(convert(uri().encode(), ip_endpoint=True))
        profile, = profiles
        self.assertEqual(profile["remarks"], "Server")
        proxy = next(item for item in profile["outbounds"] if item["tag"] == "proxy")
        self.assertEqual(proxy["settings"]["vnext"][0]["address"], "192.0.2.15")
        self.assertEqual(proxy["streamSettings"]["realitySettings"]["serverName"], "example.com")
        self.assertEqual(profile["dns"]["servers"][-2:], REMOTE_DNS)
        routing = json.loads(base64.b64decode(routing_header(True).split("onadd/")[1]))
        self.assertEqual(routing["RemoteDNSIP"], "1.1.1.1")

    def setUp(self):
        Upstream.body = uri().encode()
        Upstream.status = 200
        Upstream.calls.clear()
        Upstream.headers_to_send = {}
        Upstream.required_host = None
        self.adapter.upstream_host = ""
        real_resolve = socket.getaddrinfo
        def resolve(host, *args, **kwargs):
            if host.endswith("example.com"):
                return [(2, 1, 6, "", ("192.0.2.1", 443))]
            return real_resolve(host, *args, **kwargs)
        self.dns = patch("happ_profile.socket.getaddrinfo", side_effect=resolve)
        self.dns.start()
        self.addCleanup(self.dns.stop)

    def get(self, path="/happ/sample-token", method="GET"):
        request = urllib.request.Request(self.base + path, method=method)
        try:
            response = urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.headers, response.read()

    def test_plain_and_base64_subscriptions(self):
        for body in (uri().encode(), base64.b64encode(uri().encode())):
            Upstream.body = body
            status, headers, data = self.get()
            self.assertEqual(status, 200)
            profile, = json.loads(data)
            self.assertEqual(profile["remarks"], "Server")
            self.assertEqual(profile["meta"]["serverDescription"], "Server")
            self.assertEqual(profile["outbounds"][1]["settings"]["vnext"][0]["address"], "example.com")
            routing = json.loads(base64.b64decode(headers["routing"].rsplit("/", 1)[1]))
            self.assertEqual(routing["UseChunkFiles"], "true")
            self.assertIn("runetfreedom", routing["Geositeurl"])
            self.assertEqual(routing["RemoteDNSIP"], "1.1.1.1")
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(headers["profile-update-interval"], "1")
            self.assertEqual(headers["ping-type"], "proxy")
            self.assertEqual(headers["check-url-via-proxy"], "https://cp.cloudflare.com/generate_204")
            self.assertEqual(headers.get_content_type(), "application/json")
            self.assertEqual(base64.b64decode(headers["profile-title"].split(":", 1)[1]), b"Happ")
        self.assertEqual(Upstream.calls, ["/sub/sample-token", "/sub/sample-token"])

    def test_direct_dns_is_independent_of_proxy(self):
        _, _, body = self.get()
        split, = json.loads(body)
        domestic, system, *remote = split["dns"]["servers"]
        self.assertEqual(remote, REMOTE_DNS)
        rules = split["routing"]["rules"]
        proxy_dns = next(r for r in rules if r.get("inboundTag") == ["remote-dns"])
        self.assertEqual(proxy_dns["outboundTag"], "proxy")
        self.assertLess(rules.index(proxy_dns), next(i for i, r in enumerate(rules) if "ip" in r))
        self.assertEqual(domestic["address"], "77.88.8.8")
        self.assertEqual(system["address"], "localhost")
        self.assertEqual(set(system["domains"]), set(domestic["domains"]) | {"full:captive.apple.com"})
        self.assertTrue(domestic["skipFallback"] and system["skipFallback"])
        self.assertTrue(split["dns"]["disableFallbackIfMatch"])
        resolver_route, interceptor = rules[:2]
        direct_sites = next(r for r in rules if r["outboundTag"] == "direct" and "domain" in r)
        self.assertEqual(resolver_route["inboundTag"], [domestic["tag"]])
        self.assertEqual(resolver_route["outboundTag"], "direct")
        self.assertEqual((interceptor["port"], interceptor["outboundTag"]), ("53", "dns-out"))
        russian_sites = {"geosite:category-ru", "geosite:tld-ru", "geosite:ru-available-only-inside"}
        pinterest = {v for v in direct_sites["domain"] if v.startswith("domain:pin")}
        self.assertTrue({"domain:pin.it", "domain:pinimg.com", "domain:pinterest.com"} <= pinterest)
        self.assertTrue((russian_sites | pinterest).issubset(domestic["domains"]))
        self.assertTrue(set(system["domains"]).issubset(direct_sites["domain"]))

    def test_apple_routes_and_dns_in_both_subscriptions(self):
        store = {"domain:apps.apple.com", "domain:itunes.apple.com", "domain:mzstatic.com"}
        updates = {"full:appldnld.apple.com", "full:gdmf.apple.com", "full:gg.apple.com",
                   "full:gs.apple.com", "full:mesu.apple.com", "full:updates.cdn-apple.com",
                   "full:updates-http.cdn-apple.com", "full:xp.apple.com",
                   "full:gdmf-ados.apple.com", "full:gsra.apple.com"}
        captive = "full:captive.apple.com"
        for ip_endpoint in (False, True):
            profile, = json.loads(convert(uri().encode(), ip_endpoint=ip_endpoint))
            domestic, system, *remote = profile["dns"]["servers"]
            self.assertEqual(remote, REMOTE_DNS)
            self.assertTrue((store | updates).issubset(domestic["domains"]))
            self.assertNotIn(captive, domestic["domains"])
            expected = store | updates | {captive}
            self.assertTrue(expected.issubset(system["domains"]))
            direct = next(r["domain"] for r in profile["routing"]["rules"]
                          if "domain" in r and r["outboundTag"] == "direct")
            self.assertTrue(expected.issubset(direct))
            self.assertTrue({"domain:apple.com", "domain:cdn-apple.com", "domain:icloud.com"}.isdisjoint(direct))
            header = json.loads(base64.b64decode(routing_header(ip_endpoint).split("onadd/")[1]))
            self.assertTrue(expected.issubset(header["DirectSites"]))

    def test_passkey_and_twitch_routes_in_both_subscriptions(self):
        passkeys = {"full:cable.auth.com", "full:cable.ua5v.com",
                    "full:app-site-association.cdn-apple.com",
                    "full:app-site-association.networking.apple"}
        for ip_endpoint in (False, True):
            profile, = json.loads(convert(uri().encode(), ip_endpoint=ip_endpoint))
            self.assertTrue(profile["inbounds"][0]["sniffing"]["routeOnly"])
            rules = profile["routing"]["rules"]
            playlists = next(r for r in rules if "full:usher.ttvnw.net" in r.get("domain", []))
            direct = next(r for r in rules if "domain:hls.ttvnw.net" in r.get("domain", []))
            self.assertEqual(playlists["outboundTag"], "proxy")
            self.assertEqual(direct["outboundTag"], "direct")
            self.assertLess(rules.index(playlists), rules.index(direct))
            self.assertLess(rules.index(direct), next(i for i, r in enumerate(rules) if "ip" in r))
            self.assertTrue(passkeys.issubset(direct["domain"]))
            self.assertIn("domain:hls.live-video.net", direct["domain"])
            self.assertNotIn("domain:apple.com", direct["domain"])
            self.assertNotIn("domain:twitch.tv", direct["domain"])
            self.assertNotIn("domain:ttvnw.net", direct["domain"])
            routing = json.loads(base64.b64decode(routing_header(ip_endpoint).split("onadd/")[1]))
            self.assertTrue(passkeys.issubset(routing["DirectSites"]))
            self.assertIn("domain:playlist.ttvnw.net", routing["ProxySites"])

    def test_retired_trial_refreshes_to_ordinary_profiles(self):
        status, headers, body = self.get()
        trial_status, trial_headers, trial_body = self.get("/happ/sample-token/youtube-fast")
        self.assertEqual(trial_status, status)
        self.assertEqual(trial_body, body)
        self.assertEqual(trial_headers["profile-title"], headers["profile-title"])
        self.assertEqual(trial_headers["routing"], headers["routing"])
        self.assertEqual(Upstream.calls, ["/sub/sample-token"] * 2)
        Upstream.status = 404
        self.assertEqual(self.get("/happ/sample-token/youtube-fast")[0], 404)

    def test_debug_subscription_only_changes_logging(self):
        for encoded in (False, True):
            with self.subTest(base64=encoded):
                source = (uri() + "\n" + uri(host="new.example.com", name="Second")).encode()
                Upstream.body = base64.b64encode(source) if encoded else source
                _, normal_headers, before = self.get()
                status, headers, body = self.get("/happ/sample-token/debug")
                self.assertEqual(status, 200)
                profiles = json.loads(body)
                ordinary = json.loads(before)
                self.assertEqual(len(profiles), len(ordinary))
                self.assertEqual(headers["routing"], normal_headers["routing"])
                self.assertEqual(base64.b64decode(headers["profile-title"].split(":", 1)[1]).decode(),
                                 "Happ — диагностика")
                for diagnostic, normal in zip(profiles, ordinary):
                    self.assertEqual(diagnostic["log"], {"loglevel": "debug", "dnsLog": True})
                    diagnostic["log"] = normal["log"]
                    self.assertEqual(diagnostic, normal)
                self.assertEqual(self.get()[2], before)
                self.assertEqual(Upstream.calls[-3:], ["/sub/sample-token"] * 3)

    def test_debug_subscription_uses_upstream_authorization_and_head(self):
        path = "/happ/sample-token/debug"
        Upstream.required_host = "subscription.example.com"
        self.assertEqual(self.get(path)[0], 403)
        self.adapter.upstream_host = Upstream.required_host
        status, headers, body = self.get(path, method="HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(headers["Content-Length"]), 0)
        Upstream.status = 404
        self.assertEqual(self.get(path)[0], 404)

    def test_refresh_updates_credentials_address_and_server_list(self):
        _, _, first = self.get()
        Upstream.body = (uri("22222222-2222-4222-8222-222222222222", "new.example.com", "New")
                         + "\n" + uri(name="Second")).encode()
        status, _, second = self.get()
        self.assertEqual(status, 200)
        self.assertNotEqual(first, second)
        new, other = json.loads(second)
        self.assertEqual([new["remarks"], other["remarks"]], ["New", "Second"])
        server = new["outbounds"][1]["settings"]["vnext"][0]
        self.assertEqual(server["address"], "new.example.com")
        self.assertEqual(server["users"][0]["id"], "22222222-2222-4222-8222-222222222222")
        self.assertEqual(new["dns"]["hosts"], {"new.example.com": "192.0.2.1"})
        server = other["outbounds"][1]["settings"]["vnext"][0]
        self.assertEqual(server["address"], "example.com")
        self.assertEqual(server["users"][0]["id"], "11111111-1111-4111-8111-111111111111")

    def test_one_split_profile_per_country(self):
        countries = ["🇩🇪 Германия", "🇫🇮 Финляндия"]
        Upstream.body = "\n".join(uri(name=urllib.parse.quote(country)) for country in countries).encode()
        for suffix in ("", "/debug", "/youtube-fast"):
            with self.subTest(suffix=suffix):
                status, _, body = self.get("/happ/sample-token" + suffix)
                self.assertEqual(status, 200)
                self.assert_country_profiles(json.loads(body), countries)
        self.assert_country_profiles(json.loads(convert(Upstream.body, ip_endpoint=True)), countries)

    def assert_country_profiles(self, profiles, countries):
        self.assertEqual([p["remarks"] for p in profiles], countries)
        for profile in profiles:
            rules = profile["routing"]["rules"]
            self.assertTrue(any("geoip:ru" in r.get("ip", []) and r["outboundTag"] == "direct"
                                for r in rules))
            self.assertEqual(rules[-1]["outboundTag"], "proxy")

    def test_shared_geo_assets_cover_every_variant(self):
        _, headers, body = self.get()
        routing = json.loads(base64.b64decode(headers["routing"].rsplit("/", 1)[1]))
        available = set()
        for field in ("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp"):
            available.update(routing[field])
        self.assertNotIn("geosite:pinterest", {value.lower() for value in available})
        self.assertIn("domain:pinterest.com", routing["DirectSites"])
        required = set()
        for profile in json.loads(body):
            for resolver in profile["dns"]["servers"]:
                required.update(v for v in resolver.get("domains", [])
                                if v.startswith(("geosite:", "geoip:")))
            for rule in profile["routing"]["rules"]:
                for value in rule.get("domain", []) + rule.get("ip", []):
                    if value.startswith(("geosite:", "geoip:")):
                        required.add(value)
        self.assertEqual({v for v in available if v.startswith(("geosite:", "geoip:"))}, required)
        self.assertGreater(int(routing["LastUpdated"]), 1794145784)

    def test_routing_version_changes_only_with_policy(self):
        with tempfile.TemporaryDirectory() as folder, patch("server.time.time", return_value=1800000000):
            path = Path(folder) / "routing.json"
            original = {"DirectIp": ["geoip:private"], "Name": "Happ"}
            initial = routing_version(original, path)
            self.assertEqual(initial, 1800000000)
            with patch("server.time.time", return_value=1800000100):
                self.assertEqual(routing_version(dict(reversed(original.items())), path), initial)
            updated = routing_version({**original, "DirectIp": ["geoip:ru"]}, path)
            self.assertGreater(updated, initial)
            self.assertGreater(routing_version(original, path), updated)

    def test_unnamed_servers_get_numbered_labels(self):
        Upstream.body = (uri().split("#")[0] + "\n" + uri(host="new.example.com", name="%20")).encode()
        status, _, body = self.get()
        self.assertEqual(status, 200)
        self.assertEqual([p["remarks"] for p in json.loads(body)], ["Сервер 1", "Сервер 2"])

    def test_upstream_domain_restriction_uses_configured_host(self):
        Upstream.required_host = "subscription.example.com"
        self.assertEqual(self.get()[0], 403)
        self.adapter.upstream_host = Upstream.required_host
        self.assertEqual(self.get()[0], 200)

    def test_revoked_subscription_is_not_served_from_cache(self):
        self.assertEqual(self.get()[0], 200)
        Upstream.status = 404
        Upstream.body = b"secret upstream details"
        status, _, body = self.get()
        self.assertEqual(status, 404)
        self.assertNotIn(b"secret", body)
        self.assertNotIn(b"vless", body)

    def test_metadata_is_preserved_but_upstream_routing_is_replaced(self):
        Upstream.headers_to_send = {
            "subscription-userinfo": "upload=1; download=2; total=3; expire=4",
            "profile-update-interval": "6", "routing": "happ://routing/off",
            "set-cookie": "secret=unsafe",
        }
        _, headers, _ = self.get()
        self.assertEqual(headers["subscription-userinfo"], Upstream.headers_to_send["subscription-userinfo"])
        self.assertEqual(headers["profile-update-interval"], "6")
        self.assertTrue(headers["routing"].startswith("happ://routing/onadd/"))
        self.assertIsNone(headers.get("set-cookie"))

    def test_path_validation_prevents_upstream_url_injection(self):
        for path in ("/happ/../other", "/happ/%2fsecret", "/happ/token?url=http://evil.example",
                     "/happ/token/extra", "/happ/", "/sub/token",
                     "/happ/token/youtube-fast/extra", "/happ/token/youtube-fast?x=1",
                     "/happ/token/debug/extra", "/happ/token/debug?x=1",
                     "/happ/token/youtube-fast/debug", "/happ/token%2fdebug"):
            self.assertEqual(self.get(path)[0], 404)
        self.assertEqual(Upstream.calls, [])

    def test_redirect_is_not_followed(self):
        Upstream.status = 302
        Upstream.headers_to_send = {"Location": self.base + "/health"}
        self.assertEqual(self.get()[0], 502)
        self.assertEqual(Upstream.calls, ["/sub/sample-token"])

    def test_unsupported_or_mixed_subscription_fails_as_a_whole(self):
        for body in (b"not base64", b"[]", uri().replace("type=tcp", "type=ws").encode(),
                     (uri() + "\nvmess://unsupported").encode(), b""):
            Upstream.body = body
            status, _, response = self.get()
            self.assertEqual(status, 422)
            self.assertNotIn(b"11111111", response)

    def test_oversized_subscription_is_rejected(self):
        Upstream.body = b"x" * (MAX_SUBSCRIPTION_BYTES + 1)
        self.assertEqual(self.get()[0], 502)

    def test_excessive_server_count_is_rejected_before_resolution(self):
        Upstream.body = ("\n".join([uri()] * (MAX_PROFILES + 1))).encode()
        with patch("happ_profile.vless_outbound") as parse:
            self.assertEqual(self.get()[0], 422)
            parse.assert_not_called()

    def test_head_has_metadata_without_body(self):
        status, headers, body = self.get(method="HEAD")
        self.assertEqual(status, 200)
        self.assertGreater(int(headers["Content-Length"]), 0)
        self.assertTrue(headers["routing"].startswith("happ://routing/onadd/"))
        self.assertEqual(body, b"")

    def test_tokens_are_not_logged(self):
        output = io.StringIO()
        with contextlib.redirect_stderr(output), contextlib.redirect_stdout(output):
            self.assertEqual(self.get("/happ/private-secret-token")[0], 200)
            self.assertEqual(self.get("/happ/private-secret-token/debug")[0], 200)
        self.assertNotIn("private-secret-token", output.getvalue())


if __name__ == "__main__":
    unittest.main()
