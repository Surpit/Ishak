"""Ishak: VPN client (VLESS + Hysteria2) on top of sing-box, with a web-based UI (pywebview).
Windows, needs admin rights (TUN)."""
import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from urllib.parse import parse_qs, unquote, urlparse

APP_NAME = "Ishak"
DATA_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), APP_NAME)
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
SERVERS_PATH = os.path.join(DATA_DIR, "servers.json")
BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
UI_DIR = os.path.join(BASE_DIR, "ui")
SINGBOX = os.path.join(BASE_DIR, "sing-box.exe")
FREE_LINK = "https://network.openstack-24-cloud.kz/s/UWZvN1U0WXljQ3hWQk9Pejh6ZURKZz09"


# ======================= link parsing =======================

def _p(params, key, default=""):
    return params.get(key, [default])[0]


def _split_hostport(netloc):
    hostport = netloc.rsplit("@", 1)[-1]
    host, _, ports = hostport.rpartition(":")
    if not host:
        raise ValueError("В ссылке нет порта")
    return host.strip("[]"), ports


def _tls_block(params, security, default_sni):
    tls = {"enabled": True}
    sni = _p(params, "sni") or _p(params, "peer") or default_sni
    if sni:
        tls["server_name"] = sni
    if _p(params, "allowInsecure") in ("1", "true") or _p(params, "insecure") in ("1", "true"):
        tls["insecure"] = True
    alpn = _p(params, "alpn")
    if alpn:
        tls["alpn"] = [a for a in alpn.split(",") if a]
    fp = _p(params, "fp")
    if fp and fp != "none":
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if security == "reality":
        tls["reality"] = {
            "enabled": True,
            "public_key": _p(params, "pbk"),
            "short_id": _p(params, "sid"),
        }
        tls.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
    return tls


def parse_vless(u, params):
    host, ports = _split_hostport(u.netloc)
    out = {
        "type": "vless",
        "tag": "proxy",
        "server": host,
        "server_port": int(ports),
        "uuid": unquote(u.username or ""),
        "packet_encoding": "xudp",
        "domain_resolver": "local",
    }
    flow = _p(params, "flow")
    if flow:
        out["flow"] = flow
    security = _p(params, "security", "none")
    if security in ("tls", "reality"):
        out["tls"] = _tls_block(params, security, host)
    net = _p(params, "type", "tcp")
    if net == "ws":
        t = {"type": "ws", "path": unquote(_p(params, "path", "/"))}
        h = _p(params, "host")
        if h:
            t["headers"] = {"Host": h}
        out["transport"] = t
    elif net == "grpc":
        out["transport"] = {"type": "grpc", "service_name": unquote(_p(params, "serviceName"))}
    elif net == "httpupgrade":
        t = {"type": "httpupgrade", "path": unquote(_p(params, "path", "/"))}
        h = _p(params, "host")
        if h:
            t["host"] = h
        out["transport"] = t
    elif net not in ("tcp", ""):
        raise ValueError(f"Транспорт '{net}' не поддерживается")
    return out


def parse_hysteria2(u, params):
    host, ports = _split_hostport(u.netloc)
    password = unquote(u.username or "")
    if u.password:
        password += ":" + unquote(u.password)
    out = {
        "type": "hysteria2",
        "tag": "proxy",
        "server": host,
        "password": password,
        "domain_resolver": "local",
        "tls": {"enabled": True, "server_name": _p(params, "sni") or host},
    }
    if _p(params, "insecure") in ("1", "true"):
        out["tls"]["insecure"] = True
    alpn = _p(params, "alpn")
    if alpn:
        out["tls"]["alpn"] = [a for a in alpn.split(",") if a]
    if _p(params, "obfs") == "salamander":
        out["obfs"] = {"type": "salamander", "password": _p(params, "obfs-password")}
    port_parts = [x for x in ports.split(",") if x]
    mport = _p(params, "mport")
    if mport:
        port_parts += [x for x in mport.split(",") if x]
    first = int(port_parts[0].split("-")[0]) if port_parts else 443
    out["server_port"] = first
    ranges = [x.replace("-", ":") for x in port_parts if "-" in x]
    if ranges:
        out["server_ports"] = ranges
    return out


def parse_link(link):
    link = link.strip()
    u = urlparse(link)
    scheme = u.scheme.lower()
    params = parse_qs(u.query)
    if scheme == "vless":
        return parse_vless(u, params)
    if scheme in ("hysteria2", "hy2"):
        return parse_hysteria2(u, params)
    raise ValueError("Поддерживаются только ссылки vless:// и hysteria2:// (hy2://)")


def build_config(link):
    outbound = parse_link(link)
    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {"type": "local", "tag": "local"},
                {"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "proxy"},
            ],
            "final": "remote",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": True,
                "stack": "mixed",
            }
        ],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "outbound": "direct"},
            ],
            "final": "proxy",
            "auto_detect_interface": True,
            "default_domain_resolver": "local",
        },
    }


# ======================= countries =======================

# code: (русское название, ключевые слова в нижнем регистре)
COUNTRIES = {
    "de": ("Германия", ["germany", "german", "deutsch", "germania", "германи", "франкфурт", "frankfurt", "berlin", "falkenstein", "nuremberg"]),
    "nl": ("Нидерланды", ["netherlands", "holland", "dutch", "amsterdam", "нидерланд", "голланд", "амстердам"]),
    "us": ("США", ["united states", "usa", "america", "сша", "америк", "new york", "los angeles", "miami", "dallas", "chicago", "seattle", "ashburn"]),
    "gb": ("Великобритания", ["united kingdom", "britain", "england", "london", "великобритан", "англи", "лондон"]),
    "fr": ("Франция", ["france", "paris", "франци", "париж"]),
    "fi": ("Финляндия", ["finland", "helsinki", "финлянд", "хельсинки"]),
    "se": ("Швеция", ["sweden", "stockholm", "швеци", "стокгольм"]),
    "no": ("Норвегия", ["norway", "oslo", "норвеги"]),
    "dk": ("Дания", ["denmark", "copenhagen", "дани"]),
    "pl": ("Польша", ["poland", "warsaw", "польш", "варшав"]),
    "ru": ("Россия", ["russia", "moscow", "россия", "росси", "москва", "санкт-петербург", "petersburg"]),
    "ua": ("Украина", ["ukraine", "kyiv", "kiev", "украин", "киев"]),
    "by": ("Беларусь", ["belarus", "minsk", "беларус", "минск"]),
    "kz": ("Казахстан", ["kazakhstan", "almaty", "astana", "казахстан", "алматы"]),
    "tr": ("Турция", ["turkey", "türkiye", "turkiye", "istanbul", "турци", "стамбул"]),
    "ae": ("ОАЭ", ["emirates", "dubai", "uae", "оаэ", "дубай"]),
    "il": ("Израиль", ["israel", "tel aviv", "израил"]),
    "ge": ("Грузия", ["georgia", "tbilisi", "грузи", "тбилиси"]),
    "am": ("Армения", ["armenia", "yerevan", "армени", "ереван"]),
    "az": ("Азербайджан", ["azerbaijan", "baku", "азербайджан", "баку"]),
    "lv": ("Латвия", ["latvia", "riga", "латви", "рига"]),
    "lt": ("Литва", ["lithuania", "vilnius", "литв", "вильнюс"]),
    "ee": ("Эстония", ["estonia", "tallinn", "эстони", "таллин"]),
    "cz": ("Чехия", ["czech", "prague", "чехи", "прага"]),
    "at": ("Австрия", ["austria", "vienna", "австри", "вена"]),
    "ch": ("Швейцария", ["switzerland", "zurich", "швейцари", "цюрих"]),
    "it": ("Италия", ["italy", "milan", "rome", "итали", "милан"]),
    "es": ("Испания", ["spain", "madrid", "испани", "мадрид"]),
    "pt": ("Португалия", ["portugal", "lisbon", "португали"]),
    "ie": ("Ирландия", ["ireland", "dublin", "ирланди"]),
    "ro": ("Румыния", ["romania", "bucharest", "румыни"]),
    "bg": ("Болгария", ["bulgaria", "sofia", "болгари"]),
    "rs": ("Сербия", ["serbia", "belgrade", "серби"]),
    "md": ("Молдова", ["moldova", "chisinau", "молдов"]),
    "hu": ("Венгрия", ["hungary", "budapest", "венгри"]),
    "ca": ("Канада", ["canada", "toronto", "montreal", "канад"]),
    "br": ("Бразилия", ["brazil", "sao paulo", "бразили"]),
    "jp": ("Япония", ["japan", "tokyo", "япони", "токио"]),
    "kr": ("Южная Корея", ["korea", "seoul", "коре", "сеул"]),
    "sg": ("Сингапур", ["singapore", "сингапур"]),
    "hk": ("Гонконг", ["hong kong", "hongkong", "гонконг"]),
    "tw": ("Тайвань", ["taiwan", "taipei", "тайван"]),
    "in": ("Индия", ["india", "mumbai", "инди"]),
    "au": ("Австралия", ["australia", "sydney", "австрали"]),
    "id": ("Индонезия", ["indonesia", "jakarta", "индонези"]),
    "th": ("Таиланд", ["thailand", "bangkok", "таиланд"]),
    "vn": ("Вьетнам", ["vietnam", "вьетнам"]),
    "za": ("ЮАР", ["south africa", "юар"]),
    "ar": ("Аргентина", ["argentina", "аргентин"]),
    "mx": ("Мексика", ["mexico", "мексик"]),
    "is": ("Исландия", ["iceland", "исланд"]),
    "lu": ("Люксембург", ["luxembourg", "люксембург"]),
    "be": ("Бельгия", ["belgium", "brussels", "бельги"]),
    "gr": ("Греция", ["greece", "athens", "греци"]),
    "cy": ("Кипр", ["cyprus", "кипр"]),
    "uz": ("Узбекистан", ["uzbekistan", "tashkent", "узбекистан"]),
}

_FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")
_EMOJI_CLEAN = re.compile("[\U0001F1E6-\U0001F1FF\U0001F300-\U0001FAFF☀-➿️‍]+")


def detect_country(name, host=""):
    """Return 2-letter lower-case country code or ''."""
    m = _FLAG_RE.search(name or "")
    if m:
        code = "".join(chr(ord(c) - 0x1F1E6 + 97) for c in m.group())
        if code in COUNTRIES:
            return code
    low = (name or "").lower()
    # bracketed code or code at the start: "[DE]", "(nl)", "DE - Frankfurt", "us_1"
    m = re.match(r"^\W*([a-z]{2})(?![a-z])", low) or re.search(r"[\[\(]([a-z]{2})[\]\)]", low)
    if m and m.group(1) in COUNTRIES:
        return m.group(1)
    for code, (_, words) in COUNTRIES.items():
        for w in words:
            if w in low:
                return code
    return ""


def clean_name(name, host):
    n = _EMOJI_CLEAN.sub("", name or "").strip(" -|_·•—")
    return n or host


# ======================= servers store =======================

def make_server(link, src="manual"):
    link = link.strip()
    outbound = parse_link(link)  # validates
    u = urlparse(link)
    raw_name = unquote(u.fragment or "")
    host = outbound["server"]
    code = detect_country(raw_name, host)
    proto = "VLESS" if outbound["type"] == "vless" else "Hysteria2"
    parts = []
    if outbound["type"] == "vless":
        tls = outbound.get("tls")
        if tls and tls.get("reality"):
            parts.append("Reality")
        elif tls:
            parts.append("TLS")
        tr = outbound.get("transport", {}).get("type")
        parts.append(tr.upper() if tr else "TCP")
        if outbound.get("flow"):
            parts.append("Vision" if "vision" in outbound["flow"] else outbound["flow"])
    else:
        parts.append("QUIC")
        if outbound.get("obfs"):
            parts.append("Salamander")
        if outbound.get("server_ports"):
            parts.append("порты " + ", ".join(outbound["server_ports"]).replace(":", "–"))
    return {
        "id": hashlib.sha1(link.encode()).hexdigest()[:10],
        "src": src,
        "name": clean_name(raw_name, host),
        "country": code,
        "country_name": COUNTRIES[code][0] if code else "",
        "proto": proto,
        "extra": " · ".join(parts),
        "host": host,
        "port": outbound["server_port"],
        "link": link,
    }


def split_links(text):
    """One link per line (names may contain spaces); also split links glued by a space."""
    links = []
    for line in re.split(r"[\r\n]+", text or ""):
        for part in re.split(r"\s+(?=(?:vless|hysteria2|hy2)://)", line.strip()):
            if re.match(r"(?:vless|hysteria2|hy2)://\S", part):
                links.append(part.strip())
    return links


def _decode_header(v):
    if not v:
        return ""
    v = str(v).strip()
    if v.lower().startswith("base64:"):
        raw = v[7:]
        try:
            return base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace").strip()
        except Exception:  # noqa: BLE001
            return ""
    return unquote(v) if "%" in v else v


def fetch_subscription(url):
    """Download a subscription. Returns (links, meta{title, desc})."""
    req = urllib.request.Request(url, headers={"User-Agent": "sing-box/1.12 Ishak"})
    with urllib.request.urlopen(req, timeout=15) as r:
        body = r.read().decode("utf-8", errors="replace").strip()
        hdr = getattr(r, "headers", None)
    meta = {"title": "", "desc": ""}
    if hdr is not None:
        meta["title"] = _decode_header(hdr.get("profile-title"))
        meta["desc"] = _decode_header(hdr.get("announce"))
    if "://" not in body:
        try:
            raw = body.replace("-", "+").replace("_", "/")
            dec = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", errors="replace")
            if "://" in dec:
                body = dec
        except Exception:  # noqa: BLE001
            pass
    return split_links(body), meta


# ======================= ping =======================

def icmp_ping(host):
    try:
        out = subprocess.run(
            ["ping", "-n", "1", "-w", "2000", host],
            capture_output=True, timeout=6, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout.decode("cp866", errors="replace")
    except Exception:  # noqa: BLE001
        return -1
    m = re.search(r"[=<](\d+)\S*\s+TTL", out, re.I) or re.search(r"(?:time|время)[=<](\d+)", out, re.I)
    return max(1, int(m.group(1))) if m else -1


def tcp_ping(host, port, timeout=2.5):
    """Latency to the server in ms; -1 if unreachable. A refused connection still proves the host is alive
    (Hysteria2 listens on UDP), so its round-trip counts. Falls back to ICMP when packets are dropped."""
    t = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
        return max(1, round((time.perf_counter() - t) * 1000))
    except ConnectionRefusedError:
        return max(1, round((time.perf_counter() - t) * 1000))
    except OSError:
        pass
    return icmp_ping(host)


# ======================= API for the UI =======================

FREE_TITLE = "Бесплатные серверы"
FREE_DESC = "Публичная бесплатная подписка стороннего владельца. Скорость и стабильность не гарантируются, трафик проходит через его серверы."
STALE_AFTER = 12 * 3600


class Api:
    def __init__(self):
        self.lock = threading.RLock()
        self.servers = []
        self.subs = []
        self.selected = None
        self.proc = None
        self.status = "idle"  # idle | connecting | connected
        self.active = None
        self.since = 0.0
        self.logs = []
        self.error = ""
        self.offer_answered = False
        self.pings = {}
        self.pinging = False
        self.refreshing = False
        self._load()

    # -- storage
    def _load(self):
        try:
            with open(SERVERS_PATH, encoding="utf-8") as f:
                d = json.load(f)
            self.servers = d.get("servers", [])
            self.subs = d.get("subs", [])
            self.selected = d.get("selected")
            self.offer_answered = bool(d.get("offer_answered", False))
        except (OSError, ValueError):
            pass

    def _save(self):
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(SERVERS_PATH, "w", encoding="utf-8") as f:
                json.dump(
                    {"servers": self.servers, "subs": self.subs, "selected": self.selected,
                     "offer_answered": self.offer_answered},
                    f, ensure_ascii=False, indent=1,
                )
        except OSError:
            pass

    # -- UI state
    def state(self):
        with self.lock:
            if self.proc and self.proc.poll() is not None and self.status != "idle":
                self.status = "idle"
                self.active = None
            return {
                "servers": [{k: v for k, v in s.items() if k != "link"} for s in self.servers],
                "subs": [{"id": s["id"], "title": s.get("title", ""), "desc": s.get("desc", ""),
                          "updated": s.get("updated", 0), "free": bool(s.get("free"))} for s in self.subs],
                "pings": self.pings,
                "pinging": self.pinging,
                "refreshing": self.refreshing,
                "selected": self.selected,
                "status": self.status,
                "active": self.active,
                "elapsed": int(time.time() - self.since) if self.status == "connected" else 0,
                "logs": self.logs[-120:],
                "error": self.error,
                "offer_free": not self.offer_answered and not self.servers,
            }

    # -- adding / updating servers
    def _apply_links(self, links, src):
        """Make `src` contain exactly these links. Returns (newly_added, errors)."""
        errors, fresh = [], []
        for l in links:
            try:
                fresh.append(make_server(l, src))
            except Exception as e:  # noqa: BLE001
                errors.append(str(e))
        if not links:
            errors.append("Не нашёл ссылок vless:// или hysteria2://")
        with self.lock:
            if src != "manual":
                keep = {s["id"] for s in fresh}
                self.servers = [s for s in self.servers if s["src"] != src or s["id"] in keep]
            known = {s["id"] for s in self.servers}
            added = 0
            for s in fresh:
                if s["id"] in known:
                    continue
                known.add(s["id"])
                self.servers.append(s)
                added += 1
            if not any(s["id"] == self.selected for s in self.servers):
                self.selected = self.servers[0]["id"] if self.servers else None
            self._save()
        return added, errors

    def _add_sub(self, url, free=False):
        try:
            links, meta = fetch_subscription(url)
        except Exception as e:  # noqa: BLE001
            return 0, [f"Не удалось загрузить подписку: {e}"]
        sid = "s" + hashlib.sha1(url.encode()).hexdigest()[:8]
        with self.lock:
            sub = next((s for s in self.subs if s["id"] == sid), None)
            if not sub:
                sub = {"id": sid, "url": url}
                self.subs.append(sub)
            sub["free"] = free or sub.get("free", False)
            if sub["free"]:
                sub["title"], sub["desc"] = FREE_TITLE, FREE_DESC
            else:
                sub["title"] = meta["title"] or urlparse(url).hostname or "Подписка"
                sub["desc"] = meta["desc"]
            sub["updated"] = time.time()
        return self._apply_links(links, sid)

    def add(self, text):
        lines = [l.strip() for l in re.split(r"[\r\n]+", (text or "").strip()) if l.strip()]
        urls = [l for l in lines if re.match(r"^https?://\S+$", l)]
        rest = "\n".join(l for l in lines if l not in urls)
        added, errors = 0, []
        for url in urls:
            a, e = self._add_sub(url)
            added += a
            errors += e
        links = split_links(rest)
        if links:
            a, e = self._apply_links(links, "manual")
            added += a
            errors += e
        elif rest and not urls:
            errors.append("Не нашёл ссылок vless:// или hysteria2://")
        if not lines:
            errors.append("Пусто: вставьте ссылку на сервер или подписку")
        if added:
            self.ping_all()
        return {"added": added, "errors": errors}

    def add_free(self):
        added, errors = self._add_sub(FREE_LINK, free=True)
        if added or not errors:
            with self.lock:
                self.offer_answered = True
                self._save()
            self.ping_all()
        return {"added": added, "errors": errors}

    def decline_free(self):
        with self.lock:
            self.offer_answered = True
            self._save()

    def refresh(self, sid=None):
        """Re-download subscriptions in the background (all, or one)."""
        with self.lock:
            if self.refreshing or not self.subs:
                return False
            self.refreshing = True
            self.error = ""
        threading.Thread(target=self._refresh_worker, args=(sid,), daemon=True).start()
        return True

    def _refresh_worker(self, sid):
        try:
            for sub in list(self.subs):
                if sid and sub["id"] != sid:
                    continue
                try:
                    links, meta = fetch_subscription(sub["url"])
                except Exception as e:  # noqa: BLE001
                    self.error = f"{sub.get('title', 'Подписка')}: не удалось обновить ({e})"
                    continue
                with self.lock:
                    if not sub.get("free"):
                        sub["title"] = meta["title"] or sub.get("title", "")
                        sub["desc"] = meta["desc"] or sub.get("desc", "")
                    sub["updated"] = time.time()
                self._apply_links(links, sub["id"])
        finally:
            with self.lock:
                self.refreshing = False
        self.ping_all()

    def startup(self):
        now = time.time()
        if any(now - s.get("updated", 0) > STALE_AFTER for s in self.subs):
            self.refresh()
        else:
            self.ping_all()

    # -- ping
    def ping_all(self):
        with self.lock:
            if self.pinging or self.status != "idle" or not self.servers:
                return False
            self.pinging = True
            targets = [(s["id"], s["host"], s["port"]) for s in self.servers]
        threading.Thread(target=self._ping_worker, args=(targets,), daemon=True).start()
        return True

    def _ping_worker(self, targets):
        from concurrent.futures import ThreadPoolExecutor, as_completed
        try:
            with ThreadPoolExecutor(max_workers=12) as ex:
                futs = {ex.submit(tcp_ping, h, p): sid for sid, h, p in targets}
                for f in as_completed(futs):
                    try:
                        ms = f.result()
                    except Exception:  # noqa: BLE001
                        ms = -1
                    with self.lock:
                        self.pings[futs[f]] = ms
        finally:
            with self.lock:
                self.pinging = False

    # -- selection / removal
    def select(self, sid):
        with self.lock:
            self.selected = sid
            self._save()

    def remove(self, sid):
        if self.active == sid:
            self.disconnect()
        with self.lock:
            self.servers = [s for s in self.servers if s["id"] != sid]
            self.pings.pop(sid, None)
            if self.selected == sid:
                self.selected = self.servers[0]["id"] if self.servers else None
            self._save()

    def remove_sub(self, sid):
        with self.lock:
            ids = {s["id"] for s in self.servers if s["src"] == sid}
        if self.active in ids:
            self.disconnect()
        with self.lock:
            self.subs = [s for s in self.subs if s["id"] != sid]
            self.servers = [s for s in self.servers if s["src"] != sid]
            if self.selected in ids:
                self.selected = self.servers[0]["id"] if self.servers else None
            self._save()

    # -- connection
    def connect(self, sid=None):
        sid = sid or self.selected
        server = next((s for s in self.servers if s["id"] == sid), None)
        if not server:
            self.error = "Сначала добавьте сервер"
            return
        self.disconnect()
        self.error = ""
        try:
            cfg = build_config(server["link"])
        except Exception as e:  # noqa: BLE001
            self.error = str(e)
            return
        if not os.path.exists(SINGBOX):
            self.error = "Не найден sing-box.exe рядом с программой"
            return
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        self.logs = []
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                [SINGBOX, "run", "-c", CONFIG_PATH],
                cwd=BASE_DIR,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                creationflags=flags,
            )
        except OSError as e:
            self.error = f"Не удалось запустить: {e}"
            return
        with self.lock:
            self.proc = proc
            self.status = "connecting"
            self.active = server["id"]
            self.selected = server["id"]
            self._save()
        threading.Thread(target=self._reader, args=(proc,), daemon=True).start()
        threading.Thread(target=self._watchdog, args=(proc,), daemon=True).start()

    def _reader(self, proc):
        for raw in proc.stdout:
            line = raw.decode("utf-8", errors="replace").rstrip()
            line = re.sub(r"\x1b\[[0-9;]*m", "", line)
            with self.lock:
                if proc is not self.proc:
                    return
                self.logs.append(line)
                if "sing-box started" in line and self.status == "connecting":
                    self.status = "connected"
                    self.since = time.time()
        proc.wait()
        with self.lock:
            if proc is self.proc:
                self.status = "idle"
                self.active = None
                if proc.returncode not in (0, None):
                    tail = next((l for l in reversed(self.logs) if "FATAL" in l or "ERROR" in l), "")
                    self.error = tail[-160:] or f"sing-box завершился (код {proc.returncode})"

    def _watchdog(self, proc):
        time.sleep(6)
        with self.lock:
            if proc is self.proc and self.status == "connecting" and proc.poll() is None:
                self.status = "connected"
                self.since = time.time()

    def disconnect(self):
        with self.lock:
            p = self.proc
            self.proc = None
            self.status = "idle"
            self.active = None
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        self.ping_all()


def main():
    import webview

    api = Api()
    window = webview.create_window(
        APP_NAME,
        url=os.path.join(UI_DIR, "index.html"),
        js_api=api,
        width=460,
        height=800,
        min_size=(400, 620),
        background_color="#0e1013",
    )
    window.events.closing += lambda: api.disconnect()
    os.makedirs(DATA_DIR, exist_ok=True)
    webview.start(api.startup, storage_path=os.path.join(DATA_DIR, "webview"))


if __name__ == "__main__":
    main()
