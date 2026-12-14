"""The Happ routing profile validated on iPhone; credentials come from 3x-ui."""

import base64
import ipaddress
import json
from pathlib import Path
import socket
import urllib.parse
import uuid

PROFILE_NAMES = {
    "selective": "Заблокированное + YouTube без рекламы",
    "all-except-ru": "Всё, кроме РФ",
    "all": "Всё",
    "all-except-ru-youtube": "Всё, кроме РФ + YouTube без рекламы",
}
RU_DIRECT_SITES = [
    "geosite:category-ru", "geosite:tld-ru", "geosite:ru-available-only-inside",
]
RU_DIRECT_IP = ["geoip:ru"]

# Apple lists store content and software update endpoints separately from
# Apple Account and iCloud: https://support.apple.com/101555
APP_STORE = ["domain:apps.apple.com", "domain:itunes.apple.com", "domain:mzstatic.com"]
IOS_UPDATES = ["full:" + host for host in (
    "appldnld.apple.com", "gdmf.apple.com", "gg.apple.com", "gs.apple.com",
    "mesu.apple.com", "updates.cdn-apple.com", "updates-http.cdn-apple.com",
    "xp.apple.com", "gdmf-ados.apple.com", "gsra.apple.com",
)]
APPLE_CAPTIVE = "full:captive.apple.com"

# Happ's bundled geosite.dat may omit PINTEREST. Keep its domain suffixes
# explicit so every generated profile can start with those assets.
PINTEREST = ["domain:" + d for d in (
    "pin.it", "pinimg.com", "pinimg.com.cdn.cloudflare.net", "pinterest.map.fastly.net",
    "pinterest.at", "pinterest.be", "pinterest.ca", "pinterest.ch", "pinterest.cl",
    "pinterest.co", "pinterest.co.at", "pinterest.co.in", "pinterest.co.kr",
    "pinterest.co.nz", "pinterest.co.uk", "pinterest.com", "pinterest.com.au",
    "pinterest.com.bo", "pinterest.com.ec", "pinterest.com.mx", "pinterest.com.pe",
    "pinterest.com.py", "pinterest.com.uy", "pinterest.com.vn", "pinterest.de",
    "pinterest.dk", "pinterest.ec", "pinterest.engineering", "pinterest.es",
    "pinterest.fr", "pinterest.hu", "pinterest.id", "pinterest.ie", "pinterest.in",
    "pinterest.info", "pinterest.it", "pinterest.jp", "pinterest.kr", "pinterest.mx",
    "pinterest.net", "pinterest.nl", "pinterest.nz", "pinterest.pe", "pinterest.ph",
    "pinterest.pt", "pinterest.ru", "pinterest.se", "pinterest.th", "pinterest.tw",
    "pinterest.uk", "pinterest.vn", "pinterestmail.com",
)]

# Keep master and rendition playlists on VLESS, including legacy video-weaver
# hosts under the same HLS suffixes as the direct segment servers.
TWITCH_PLAYLISTS = [
    "full:gql.twitch.tv", "full:usher.ttvnw.net",
    "domain:playlist.ttvnw.net", "domain:playlist.live-video.net",
    r"regexp:^video-weaver[.-].*\.hls\.(ttvnw|live-video)\.net$",
]
TWITCH_VIDEO = ["domain:hls.ttvnw.net", "domain:hls.live-video.net"]

YOUTUBE = [
    "regexp:(^|\\.)youtube\\.[a-z.]+$",
    *["domain:" + d for d in (
        "googlevideo.com", "youtu.be", "yt.be", "ytimg.com", "ggpht.com",
        "youtube-nocookie.com", "youtubekids.com", "youtube.googleapis.com",
        "youtubei.googleapis.com", "youtubeembeddedplayer.googleapis.com",
        "wide-youtube.l.google.com", "youtube-ui.l.google.com",
    )],
    "full:yt3.googleusercontent.com",
]
DISCORD = ["domain:" + d for d in (
    "discord.com", "discord.gg", "discord.media", "discordapp.com",
    "discordapp.net", "discordcdn.com", "discord.co", "dis.gd",
    "discord.gift", "discord.gifts", "discordstatus.com", "discord.dev",
    "discord-activities.com", "discordactivities.com", "discordsays.com",
)] + ["full:discord-attachments-uploads-prd.storage.googleapis.com"]


def vless_outbound(subscription, *, ip_endpoint=False):
    text = subscription.strip()
    if not text.startswith("vless://"):
        text = base64.b64decode(text + "=" * (-len(text) % 4)).decode()
    links = [line.strip() for line in text.splitlines() if line.startswith("vless://")]
    if len(links) != 1:
        raise ValueError("Expected exactly one VLESS server; choose one URI explicitly.")
    uri = urllib.parse.urlsplit(links[0])
    params = urllib.parse.parse_qs(uri.query)
    value = lambda key, default="": params.get(key, [default])[0]
    if value("type", "tcp") != "tcp" or value("security") != "reality":
        raise ValueError("This builder supports VLESS TCP REALITY only.")
    user_id = str(uuid.UUID(uri.username or ""))
    if not uri.hostname or not uri.port or not value("pbk") or not value("sni"):
        raise ValueError("Missing server, port, REALITY public key or SNI.")
    # A static bootstrap prevents the VLESS endpoint needing its own tunneled DNS.
    try:
        host_ip = str(ipaddress.ip_address(uri.hostname))
    except ValueError:
        addresses = socket.getaddrinfo(uri.hostname, uri.port, type=socket.SOCK_STREAM)
        host_ip = next((address[4][0] for address in addresses if address[0] == socket.AF_INET),
                       addresses[0][4][0])
    outbound = {
        "tag": "proxy", "protocol": "vless",
        "settings": {"vnext": [{"address": host_ip if ip_endpoint else uri.hostname, "port": uri.port,
            "users": [{"id": user_id, "encryption": "none", "flow": value("flow")}]}]},
        "streamSettings": {
            "network": "tcp", "security": "reality",
            "realitySettings": {
                "serverName": value("sni"), "fingerprint": value("fp", "chrome"),
                "publicKey": value("pbk"), "shortId": value("sid"),
                "spiderX": value("spx", "/"),
            },
        },
    }
    return outbound, {} if ip_endpoint else {uri.hostname: host_ip}


REMOTE_DNS = ("1.1.1.1", "8.8.8.8")


def rule(tag, **fields):
    return {"type": "field", **fields, "outboundTag": tag}


def profile_policy(mode, base):
    """Subscription DNS and routes, independent of server credentials."""
    dns = {"servers": [
        {"address": f"https://{ip}/dns-query", "tag": "remote-dns", "timeoutMs": 1800}
        for ip in REMOTE_DNS
    ]}
    direct_sites = ["geosite:private"]
    direct_ips = ["geoip:private"]
    rules = []
    if mode == "all-except-ru":
        direct_dns = RU_DIRECT_SITES + PINTEREST + APP_STORE + IOS_UPDATES
        # A Wi-Fi login portal may need the network's own DNS before Internet access.
        system_dns = direct_dns + [APPLE_CAPTIVE]
        direct_sites = base["DirectSites"] + system_dns + TWITCH_VIDEO
        direct_ips += RU_DIRECT_IP
        dns["servers"] = [
            {"address": base["DomesticDNSIP"], "domains": direct_dns,
             "tag": "ru-dns", "skipFallback": True, "timeoutMs": 1500},
            {"address": "localhost", "domains": system_dns, "skipFallback": True},
            *dns["servers"],
        ]
        dns["disableFallbackIfMatch"] = True
        # The resolver's own UDP/53 traffic must bypass the client DNS interceptor.
        rules.append(rule("direct", inboundTag=["ru-dns"]))
    elif mode == "all-except-ru-youtube":
        direct_sites += PINTEREST
    rules += [
        rule("dns-out", port="53", network="tcp,udp"),
        rule("proxy", inboundTag=["remote-dns"]),
    ]
    if mode == "all-except-ru":
        rules.append(rule("proxy", domain=TWITCH_PLAYLISTS))
    rules += [
        rule("direct", domain=direct_sites),
        rule("direct", ip=direct_ips),
    ]
    if mode == "all-except-ru-youtube":
        rules += [
            # Apply YouTube handling before Russia's IP exceptions: Google
            # video caches may be located in Russia. Private IPs stay direct.
            rule("block", domain=YOUTUBE, network="udp", port="443"),
            rule("youtube-dpi", domain=YOUTUBE, network="tcp"),
            rule("direct", domain=RU_DIRECT_SITES),
            # IP-only QUIC to Russian Google caches must not escape through
            # geoip:ru when sniffing misses the hostname. Keep private
            # destinations and recognized Russian domains above this rule.
            rule("block", network="udp", port="443"),
            rule("direct", ip=RU_DIRECT_IP),
        ]
    rules.append(rule("proxy", network="tcp,udp"))
    return dns, rules


def build(subscription, port=10808, *, mode="selective", ip_endpoint=False):
    name = PROFILE_NAMES[mode]
    base = json.loads(Path(__file__).with_name("routing.json").read_text())
    proxy, hosts = vless_outbound(subscription, ip_endpoint=ip_endpoint)
    remote_dns = "8.8.8.8" if ip_endpoint else "1.1.1.1"
    config = {
        "remarks": name,
        "log": {"loglevel": "warning"},
        "dns": {"hosts": hosts, "servers": [f"https://{remote_dns}/dns-query"],
                "queryStrategy": "UseIPv4"},
        "inbounds": [{
            "tag": "socks", "listen": "127.0.0.1", "port": port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"],
                         "routeOnly": True},
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {},
             "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}}},
            proxy,
            {"tag": "youtube-dpi", "protocol": "freedom",
             "settings": {"domainStrategy": "UseIPv4", "fragment": {
                 "packets": "tlshello", "length": "1-3", "interval": "1-2"}},
             "streamSettings": {"sockopt": {"tcpNoDelay": True}}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
            {"tag": "dns-out", "protocol": "dns", "settings": {}},
        ],
        "routing": {"domainStrategy": base["DomainStrategy"], "rules": [
            rule("dns-out", port="53", network="tcp,udp"),
            rule("direct", ip=base["DirectIp"]),
            rule("direct", domain=base["DirectSites"] + PINTEREST),
            # Supercell's game protocol has no HTTP/TLS domain for sniffing.
            # Cover IP-only login/game traffic; private destinations stay direct.
            # Other apps connecting to this destination port also use the proxy.
            rule("proxy", network="tcp,udp", port="9339"),
            # TLS fragmentation cannot handle QUIC; sniffing may miss its domain.
            # Block UDP/443 even for IP-only traffic, after the direct exceptions.
            rule("block", network="udp", port="443"),
            rule("youtube-dpi", domain=YOUTUBE, network="tcp"),
            rule("proxy", domain=DISCORD),
            # IP-only Discord voice traffic cannot be matched by domain.
            # These ranges also affect other apps using the same UDP ports.
            rule("proxy", network="udp", port="19294-19344,50000-65535"),
            rule("proxy", ip=[remote_dns] + base["ProxyIp"]),
            rule("proxy", domain=base["ProxySites"]),
            rule("direct", network="tcp,udp"),
        ]},
    }
    if mode != "selective":
        # Keep each JSON configuration self-contained. Happ's routing header
        # only supplies shared geo assets; it does not override these rules.
        youtube_direct = mode == "all-except-ru-youtube"
        outbound_tags = {"proxy", "direct", "dns-out"}
        if youtube_direct:
            outbound_tags.update(("youtube-dpi", "block"))
        config["outbounds"] = [
            out for out in config["outbounds"]
            if out["tag"] in outbound_tags
        ]
        dns, rules = profile_policy(mode, base)
        config["dns"].update(dns)
        config["routing"] = {"domainStrategy": "IPOnDemand", "rules": rules}
    return config
