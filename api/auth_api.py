"""
auth API — Zero-Cost Hardened OSINT, DoH & SQLite Entity Graph Engine
=====================================================================
FastAPI backend & shared OSINT engine for the `auth` desktop app and
Discord bot integrations.

Upgrades in v3.0:
  - DNS-over-HTTPS (DoH) via Cloudflare / Google (no local UDP DNS leaks)
  - Proxy-aware TTL cache keys (10-min TTL)
  - SPF ip4, crt.sh high-value subdomain origin IPs, RDAP & Wayback Machine CDX
  - WhatsMyName cached rulesets (Top ~40 vs Extended ~120) via curl_cffi
  - Bluesky AT Protocol, OpenPGP Keyserver & Hudson Rock OSINT integration
  - Cross-pivot corroboration confidence upgrade & persistent SQLite graph (osint_graph.db)
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import dns.resolver  # noqa: F401
import phonenumbers
from phonenumbers import carrier as pn_carrier
from phonenumbers import geocoder as pn_geocoder
from phonenumbers import timezone as pn_timezone
import requests
import tldextract
import whois
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

import scraper  # noqa: E402

try:
    from curl_cffi import requests as cffi_requests

    HAS_CURL_CFFI = True
except ImportError:
    cffi_requests = None
    HAS_CURL_CFFI = False


# ---------------------------------------------------------------------------
# APP, PATHS, PROXY & UNIFIED HTTP CLIENT
# ---------------------------------------------------------------------------
WMN_CACHE_PATH = os.path.join(_APP_DIR, "wmn-data.json")
WMN_MAX_AGE_SECONDS = 7 * 86400
GRAPH_DB_PATH = os.path.join(_APP_DIR, "osint_graph.db")

app = FastAPI(
    title="auth API",
    description="Zero-Cost Hardened OSINT, DoH & Persistent Entity Graph REST API.",
    version="3.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_KEY = os.environ.get("AUTH_API_KEY", "").strip()
SEC_EDGAR_USER_AGENT = os.environ.get("SEC_EDGAR_USER_AGENT", "auth-OSINT-Suite/3.1 (contact@osint-local.org)").strip()
COURTLISTENER_API_TOKEN = os.environ.get("COURTLISTENER_API_TOKEN", "").strip()
URLSCAN_API_KEY = os.environ.get("URLSCAN_API_KEY", "").strip()
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
MASTODON_INSTANCE = os.environ.get("MASTODON_INSTANCE", "mastodon.social").strip()
ARCGIS_PROPERTY_URL = os.environ.get("ARCGIS_PROPERTY_URL", "").strip()
ENABLE_HEADLESS_SCRAPE = os.environ.get("ENABLE_HEADLESS_SCRAPE", "true").lower() == "true"

REQUEST_TIMEOUT = 6
_PROXY_LOCK = threading.Lock()
_GLOBAL_PROXY_URL: str = os.environ.get("PROXY_URL", "").strip()

HTTP_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": "",
    "DNT": "1",
}

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None)

_IP_API_LOCK = threading.Lock()
_IP_API_BLOCKED_UNTIL: float = 0.0


def set_proxy_url(proxy_url: str) -> None:
    global _GLOBAL_PROXY_URL
    with _PROXY_LOCK:
        _GLOBAL_PROXY_URL = (proxy_url or "").strip()


def get_proxy_url() -> str:
    with _PROXY_LOCK:
        return _GLOBAL_PROXY_URL


def _get_proxies_dict() -> Optional[Dict[str, str]]:
    p = get_proxy_url()
    return {"http": p, "https": p} if p else None


# ---------------------------------------------------------------------------
# SSRF & PRIVATE IP GUARDRAILS
# ---------------------------------------------------------------------------
def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_reserved
        and not ip_obj.is_multicast
    )


def _doh_query(name: str, rtype: str = "A") -> List[str]:
    """Query DNS-over-HTTPS (Cloudflare primary, Google fallback) via proxy-aware HTTP client."""
    qname = name.strip().rstrip(".")
    rtype_u = rtype.strip().upper()
    type_codes = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}
    expected_code = type_codes.get(rtype_u)

    endpoints = [
        (f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(qname)}&type={rtype_u}", {"Accept": "application/dns-json"}),
        (f"https://dns.google/resolve?name={urllib.parse.quote(qname)}&type={rtype_u}", {"Accept": "application/json"}),
    ]
    proxies = _get_proxies_dict()
    for url, hdrs in endpoints:
        try:
            merged = dict(HTTP_HEADERS)
            merged.update(hdrs)
            r = requests.get(url, headers=merged, timeout=5, proxies=proxies)
            if r.status_code != 200:
                continue
            data = r.json()
            answers = data.get("Answer") or []
            out: List[str] = []
            for ans in answers:
                if expected_code and ans.get("type") not in (expected_code, None):
                    continue
                val = str(ans.get("data", "")).strip()
                if rtype_u == "MX":
                    parts = val.split()
                    val = parts[-1].rstrip(".").lower() if parts else val
                elif rtype_u in ("CNAME", "NS", "PTR"):
                    val = val.rstrip(".").lower()
                elif rtype_u == "TXT":
                    val = val.strip('"')
                if val:
                    out.append(val)
            return out
        except Exception:
            continue
    return []


def is_safe_public_url(url: str) -> bool:
    """Validate URL scheme and verify resolved IPs (via DoH if no socks5h) are strictly public."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").strip().lower()
        if not host or host in ("localhost", "ip6-localhost"):
            return False
        try:
            ipaddress.ip_address(host)
            return is_public_ip(host)
        except ValueError:
            pass
        if get_proxy_url().lower().startswith("socks5h://"):
            return True
        if host in ("cloudflare-dns.com", "dns.google"):
            return True
        cached_safe = cache_get(f"safe_host:{host}")
        if cached_safe is not None:
            return bool(cached_safe.get("safe"))
        a_ips = _doh_query(host, "A") + _doh_query(host, "AAAA")
        ok = bool(a_ips) and all(is_public_ip(ip) for ip in a_ips)
        cache_set(f"safe_host:{host}", {"safe": ok}, ttl=600)
        return ok
    except Exception:
        return False


def _http_get(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = REQUEST_TIMEOUT,
    allow_redirects: bool = True,
    use_cffi: bool = False,
) -> Any:
    if not is_safe_public_url(url):
        raise ValueError(f"Blocked unsafe or private URL: {url}")

    merged_headers = dict(HTTP_HEADERS)
    if headers:
        merged_headers.update(headers)
    merged_headers["Referer"] = ""
    merged_headers["DNT"] = "1"
    proxies = _get_proxies_dict()

    if use_cffi and HAS_CURL_CFFI:
        return cffi_requests.get(
            url, headers=merged_headers, timeout=timeout, allow_redirects=allow_redirects, proxies=proxies, impersonate="chrome"
        )
    return requests.get(url, headers=merged_headers, timeout=timeout, allow_redirects=allow_redirects, proxies=proxies)


def _http_head(url: str, timeout: int = 4) -> Any:
    if not is_safe_public_url(url):
        raise ValueError(f"Blocked unsafe or private URL: {url}")
    return requests.head(url, headers=HTTP_HEADERS, timeout=timeout, allow_redirects=False, proxies=_get_proxies_dict())


# ---------------------------------------------------------------------------
# PROXY-AWARE 10-MINUTE IN-MEMORY TTL CACHE
# ---------------------------------------------------------------------------
TTL_SECONDS = 600
_CACHE_LOCK = threading.Lock()
_TTL_CACHE: Dict[str, Tuple[float, Any]] = {}


def cache_get(key: str) -> Optional[Any]:
    full_key = f"{get_proxy_url()}|{key}"
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _TTL_CACHE.get(full_key)
        if not entry:
            return None
        expires_at, val = entry
        if now > expires_at:
            _TTL_CACHE.pop(full_key, None)
            return None
        return val


def cache_set(key: str, value: Any, ttl: int = TTL_SECONDS) -> None:
    full_key = f"{get_proxy_url()}|{key}"
    with _CACHE_LOCK:
        _TTL_CACHE[full_key] = (time.monotonic() + ttl, value)


def cached_call(cache_key: str, fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    hit = cache_get(cache_key)
    if hit is not None:
        return hit
    res = fn()
    if res.get("status") in ("ok", "partial"):
        cache_set(cache_key, res)
    return res


# ---------------------------------------------------------------------------
# PERSISTENT SQLITE ENTITY GRAPH (osint_graph.db) — WAL & COMPOSITE INDEXES
# ---------------------------------------------------------------------------
_GRAPH_LOCK = threading.Lock()


def _get_graph_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(GRAPH_DB_PATH)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA cache_size = -64000;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    return conn


def _init_graph_db() -> None:
    with _GRAPH_LOCK:
        conn = _get_graph_conn()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS entities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    type TEXT NOT NULL,
                    canonical_value TEXT NOT NULL,
                    source_mode TEXT NOT NULL DEFAULT 'live_lookup',
                    confidence_tier TEXT NOT NULL DEFAULT 'confirmed_api',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    UNIQUE(type, canonical_value)
                )
                """
            )
            existing_ent_cols = {r[1] for r in conn.execute("PRAGMA table_info(entities)").fetchall()}
            for col_name, col_def in (
                ("source_mode", "TEXT NOT NULL DEFAULT 'live_lookup'"),
                ("confidence_tier", "TEXT NOT NULL DEFAULT 'confirmed_api'"),
            ):
                if col_name not in existing_ent_cols:
                    conn.execute(f"ALTER TABLE entities ADD COLUMN {col_name} {col_def}")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS edges (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_id INTEGER NOT NULL,
                    target_id INTEGER NOT NULL,
                    source_type TEXT NOT NULL DEFAULT '',
                    source_value TEXT NOT NULL DEFAULT '',
                    target_type TEXT NOT NULL DEFAULT '',
                    target_value TEXT NOT NULL DEFAULT '',
                    relation TEXT NOT NULL,
                    module TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    ingestion_type TEXT NOT NULL DEFAULT 'live_lookup',
                    source_mode TEXT NOT NULL DEFAULT 'live_lookup',
                    confidence_tier TEXT NOT NULL DEFAULT 'confirmed_api',
                    timestamp TEXT NOT NULL,
                    UNIQUE(source_id, target_id, relation, module)
                )
                """
            )
            # Migrate existing DBs if missing new columns
            existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(edges)").fetchall()}
            for col_name, col_def in (
                ("source_type", "TEXT NOT NULL DEFAULT ''"),
                ("source_value", "TEXT NOT NULL DEFAULT ''"),
                ("target_type", "TEXT NOT NULL DEFAULT ''"),
                ("target_value", "TEXT NOT NULL DEFAULT ''"),
                ("ingestion_type", "TEXT NOT NULL DEFAULT 'live_lookup'"),
                ("source_mode", "TEXT NOT NULL DEFAULT 'live_lookup'"),
                ("confidence_tier", "TEXT NOT NULL DEFAULT 'confirmed_api'"),
            ):
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE edges ADD COLUMN {col_name} {col_def}")

            conn.execute("CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(source_type, source_value)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(target_type, target_value)")
            conn.commit()
        finally:
            conn.close()


_init_graph_db()


def _upsert_entity(
    conn: sqlite3.Connection,
    etype: str,
    canonical_val: str,
    now_iso: str,
    source_mode: str = "live_lookup",
    confidence_tier: str = "confirmed_api",
) -> int:
    conn.execute(
        """
        INSERT INTO entities (type, canonical_value, source_mode, confidence_tier, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(type, canonical_value) DO UPDATE SET
            last_seen = excluded.last_seen,
            source_mode = excluded.source_mode,
            confidence_tier = excluded.confidence_tier
        """,
        (etype, canonical_val, source_mode, confidence_tier, now_iso, now_iso),
    )
    row = conn.execute(
        "SELECT id FROM entities WHERE type = ? AND canonical_value = ?", (etype, canonical_val)
    ).fetchone()
    return int(row[0])


def record_graph_edges(
    edges_to_add: List[Tuple[str, str, str, str, str, str, str]],
    ingestion_type: str = "live_lookup",
    source_mode: Optional[str] = None,
    confidence_tier: str = "confirmed_api",
) -> int:
    """Batch-insert entities & directed pivot edges with provenance (`source_mode` & `confidence_tier`)."""
    if not edges_to_add:
        return 0
    s_mode = source_mode or ingestion_type
    now_iso = datetime.datetime.now(tz=datetime.timezone.utc).isoformat(timespec="seconds")
    inserted = 0
    with _GRAPH_LOCK:
        conn = _get_graph_conn()
        try:
            for stype, sval, dtype, dval, rel, mod, conf in edges_to_add:
                sid = _upsert_entity(conn, stype, sval, now_iso, source_mode=s_mode, confidence_tier=confidence_tier)
                did = _upsert_entity(conn, dtype, dval, now_iso, source_mode=s_mode, confidence_tier=confidence_tier)
                conn.execute(
                    """
                    INSERT INTO edges (
                        source_id, target_id, source_type, source_value, target_type, target_value,
                        relation, module, confidence, ingestion_type, source_mode, confidence_tier, timestamp
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_id, target_id, relation, module)
                    DO UPDATE SET
                        confidence = excluded.confidence,
                        source_type = excluded.source_type,
                        source_value = excluded.source_value,
                        target_type = excluded.target_type,
                        target_value = excluded.target_value,
                        source_mode = excluded.source_mode,
                        confidence_tier = excluded.confidence_tier,
                        timestamp = excluded.timestamp
                    """,
                    (sid, did, stype, sval, dtype, dval, rel, mod, conf, ingestion_type, s_mode, confidence_tier, now_iso),
                )
                inserted += 1
            conn.commit()
        finally:
            conn.close()
    return inserted


def query_historical_correlations(entities: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    """Query prior cross-case links using composite indexes on (source_type, source_value) / (target_type, target_value)."""
    if not entities:
        return []
    correlations: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str, str]] = set()
    with _GRAPH_LOCK:
        conn = _get_graph_conn()
        try:
            for etype, cval in entities:
                row = conn.execute(
                    "SELECT id, first_seen, last_seen FROM entities WHERE type = ? AND canonical_value = ?",
                    (etype, cval),
                ).fetchone()
                if not row:
                    continue
                eid, first_seen, last_seen = row
                q_edges = conn.execute(
                    """
                    SELECT e1.type, e1.canonical_value, ed.relation, e2.type, e2.canonical_value,
                           ed.module, ed.confidence, ed.ingestion_type, ed.source_mode, ed.confidence_tier, ed.timestamp
                    FROM edges ed
                    JOIN entities e1 ON ed.source_id = e1.id
                    JOIN entities e2 ON ed.target_id = e2.id
                    WHERE (ed.source_type = ? AND ed.source_value = ?)
                       OR (ed.target_type = ? AND ed.target_value = ?)
                       OR ed.source_id = ? OR ed.target_id = ?
                    ORDER BY ed.timestamp DESC LIMIT 20
                    """,
                    (etype, cval, etype, cval, eid, eid),
                ).fetchall()
                for st, sv, rel, dt, dv, mod, conf, ing_type, s_mode, c_tier, ts in q_edges:
                    sig = (f"{st}:{sv}", rel, f"{dt}:{dv}", mod)
                    if sig not in seen:
                        seen.add(sig)
                        correlations.append({
                            "source": f"{st}:{sv}",
                            "relation": rel,
                            "target": f"{dt}:{dv}",
                            "module": mod,
                            "confidence": conf,
                            "ingestion_type": ing_type,
                            "source_mode": s_mode,
                            "confidence_tier": c_tier,
                            "entity_first_seen": first_seen,
                            "entity_last_seen": last_seen,
                            "edge_timestamp": ts,
                        })
        finally:
            conn.close()
    return correlations


def get_graph_stats() -> Dict[str, Any]:
    """Return total node count, total edge count, and breakdown by ingestion_type."""
    with _GRAPH_LOCK:
        conn = _get_graph_conn()
        try:
            nodes = conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
            edges = conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
            rows = conn.execute("SELECT ingestion_type, COUNT(*) FROM edges GROUP BY ingestion_type").fetchall()
            breakdown = {"live_lookup": 0, "bulk_seed": 0}
            for ing_type, cnt in rows:
                breakdown[str(ing_type)] = int(cnt)
            return {"total_nodes": int(nodes), "total_edges": int(edges), "breakdown": breakdown}
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# CONSTANTS, WHATSMYNAME RULESETS & NORMALIZATION
# ---------------------------------------------------------------------------
FALLBACK_WMN_SITES: List[Dict[str, Any]] = [
    {"name": "GitHub", "uri_check": "https://github.com/{account}", "e_code": 200, "e_string": "github", "cat": "coding"},
    {"name": "GitLab", "uri_check": "https://gitlab.com/{account}", "e_code": 200, "e_string": "gitlab", "cat": "coding"},
    {"name": "Reddit", "uri_check": "https://www.reddit.com/user/{account}", "e_code": 200, "e_string": "reddit", "cat": "social"},
    {"name": "X / Twitter", "uri_check": "https://x.com/{account}", "e_code": 200, "e_string": "{account}", "cat": "social"},
    {"name": "Instagram", "uri_check": "https://www.instagram.com/{account}/", "e_code": 200, "e_string": 'property="og:title"', "cat": "social"},
    {"name": "TikTok", "uri_check": "https://www.tiktok.com/@{account}", "e_code": 200, "e_string": "@{account}", "cat": "social"},
    {"name": "LinkedIn", "uri_check": "https://www.linkedin.com/in/{account}", "e_code": 200, "e_string": "{account}", "cat": "social"},
    {"name": "Twitch", "uri_check": "https://www.twitch.tv/{account}", "e_code": 200, "e_string": "twitch", "cat": "gaming"},
    {"name": "Steam", "uri_check": "https://steamcommunity.com/id/{account}", "e_code": 200, "e_string": "steamcommunity", "cat": "gaming"},
    {"name": "Roblox", "uri_check": "https://www.roblox.com/user.aspx?username={account}", "e_code": 200, "e_string": "roblox", "cat": "gaming"},
    {"name": "Telegram", "uri_check": "https://t.me/{account}", "e_code": 200, "e_string": "tgme_page_title", "cat": "social"},
    {"name": "Pinterest", "uri_check": "https://www.pinterest.com/{account}/", "e_code": 200, "e_string": "pinterest", "cat": "social"},
    {"name": "SoundCloud", "uri_check": "https://soundcloud.com/{account}", "e_code": 200, "e_string": "soundcloud", "cat": "music"},
    {"name": "Linktree", "uri_check": "https://linktr.ee/{account}", "e_code": 200, "e_string": "linktr.ee", "cat": "social"},
    {"name": "Medium", "uri_check": "https://medium.com/@{account}", "e_code": 200, "e_string": "medium", "cat": "blog"},
    {"name": "Dev.to", "uri_check": "https://dev.to/{account}", "e_code": 200, "e_string": "dev.to", "cat": "coding"},
    {"name": "Keybase", "uri_check": "https://keybase.io/{account}", "e_code": 200, "e_string": "keybase", "cat": "tech"},
    {"name": "Patreon", "uri_check": "https://www.patreon.com/{account}", "e_code": 200, "e_string": "patreon", "cat": "social"},
    {"name": "Chess.com", "uri_check": "https://www.chess.com/member/{account}", "e_code": 200, "e_string": "chess", "cat": "gaming"},
    {"name": "YouTube", "uri_check": "https://www.youtube.com/@{account}", "e_code": 200, "e_string": "youtube", "cat": "video"},
]

_WMN_LOCK = threading.Lock()


def load_whatsmyname_sites(scan_tier: str = "top") -> List[Dict[str, Any]]:
    """Load WhatsMyName rulesets (cached locally for 7 days; fallback to built-in subset)."""
    limit = 120 if scan_tier.lower() == "extended" else 40
    sites_data: List[Dict[str, Any]] = []

    with _WMN_LOCK:
        need_fetch = True
        if os.path.exists(WMN_CACHE_PATH):
            age = time.time() - os.path.getmtime(WMN_CACHE_PATH)
            if age < WMN_MAX_AGE_SECONDS:
                need_fetch = False
        if need_fetch:
            try:
                r = _http_get("https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json", timeout=8)
                if r.status_code == 200:
                    with open(WMN_CACHE_PATH, "w", encoding="utf-8") as f:
                        f.write(r.text)
            except Exception:
                pass
        if os.path.exists(WMN_CACHE_PATH):
            try:
                with open(WMN_CACHE_PATH, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                sites_data = raw.get("sites", [])
            except Exception:
                sites_data = []

    if not sites_data:
        return FALLBACK_WMN_SITES[:limit]

    # Prioritize fallback high-signal names + coding, social, gaming, forum categories
    preferred_cats = {"coding", "social", "gaming", "forum", "tech", "video"}
    high_signal_names = {s["name"].lower() for s in FALLBACK_WMN_SITES}
    top_list: List[Dict[str, Any]] = []
    rest_list: List[Dict[str, Any]] = []

    for s in sites_data:
        if not s.get("valid", True) or not s.get("uri_check"):
            continue
        cat = (s.get("cat") or "").lower()
        name_low = (s.get("name") or "").lower()
        if name_low in high_signal_names:
            top_list.append(s)
        elif cat in preferred_cats:
            rest_list.append(s)

    combined = top_list + rest_list
    return (combined if combined else FALLBACK_WMN_SITES)[:limit]


SOFT_404_MARKERS = (
    "page isn't available", "sorry, this page", "this account doesn't exist",
    "couldn't find this account", "nobody on reddit goes by that name",
    "page not found", "user not found", "the specified profile could not be found",
    "this user does not exist", "doesn't exist", "404 not found",
)

LOGIN_WALL_URL_MARKERS = ("/login", "/accounts/login", "/authwall", "/checkpoint", "/challenge", "/signin", "uas/login")
LOGIN_WALL_BODY_MARKERS = (
    "log in to continue", "sign in to view", "join linkedin", "captcha",
    "verify you are human", "enable javascript and cookies", "just a moment...",
)

COMMON_EMAIL_PROVIDERS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "msn.com", "yahoo.com", "ymail.com", "icloud.com", "me.com", "mac.com",
    "proton.me", "protonmail.com", "aol.com", "zoho.com", "gmx.com", "mail.com",
}

MAJOR_MX_PROVIDERS = (
    "google.com", "googlemail.com", "protection.outlook.com", "outlook.com",
    "microsoft.com", "protonmail.ch", "proton.ch", "zoho.com", "icloud.com",
    "me.com", "yahoodns.net", "mimecast.com", "pphosted.com",
)

CDN_PROVIDERS = (
    "cloudflare", "akamai", "fastly", "cloudfront", "imperva",
    "incapsula", "sucuri", "edgecast", "stackpath", "bunnycdn", "vercel", "netlify",
)

CLOUD_HOSTING_KEYWORDS = (
    "amazon", "aws", "google", "gcp", "microsoft", "azure",
    "digitalocean", "linode", "akamai", "vultr", "ovh", "hetzner", "godaddy", "namecheap",
)

LINK_IN_BIO_AGGREGATORS = {"linktr.ee", "beacons.ai", "carrd.co", "taplink.cc", "bio.link"}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "ow.ly"}
HIGH_VALUE_SUBDOMAIN_PREFIXES = ("mail.", "direct.", "dev.", "staging.", "cpanel.", "api.")
COMMON_SUBDOMAIN_PROBE = (
    "www", "mail", "webmail", "smtp", "mx", "api", "app", "dev", "staging", "test",
    "beta", "admin", "panel", "cpanel", "direct", "origin", "play", "play0", "play1",
    "play2", "play3", "stream", "status", "vpn", "portal",
)

US_AREA_CODES = {
    "201": "New Jersey", "202": "Washington D.C.", "203": "Connecticut", "205": "Alabama",
    "206": "Washington (Seattle)", "207": "Maine", "208": "Idaho", "209": "California",
    "210": "Texas (San Antonio)", "212": "New York City", "213": "California (LA)",
    "214": "Texas (Dallas)", "215": "Pennsylvania (Philly)", "216": "Ohio (Cleveland)",
    "305": "Florida (Miami)", "310": "California (LA)", "312": "Illinois (Chicago)",
    "313": "Michigan (Detroit)", "323": "California (LA)", "347": "New York City",
    "404": "Georgia (Atlanta)", "407": "Florida (Orlando)", "410": "Maryland (Baltimore)",
    "415": "California (SF)", "469": "Texas (Dallas)", "480": "Arizona (Phoenix)",
    "504": "Louisiana (New Orleans)", "512": "Texas (Austin)", "602": "Arizona (Phoenix)",
    "617": "Massachusetts (Boston)", "619": "California (San Diego)", "646": "New York City",
    "702": "Nevada (Las Vegas)", "704": "North Carolina (Charlotte)", "713": "Texas (Houston)",
    "718": "New York City", "786": "Florida (Miami)", "801": "Utah (Salt Lake City)",
    "813": "Florida (Tampa)", "904": "Florida (Jacksonville)", "917": "New York City",
    "929": "New York City", "954": "Florida", "972": "Texas (Dallas)",
}

URL_RE = re.compile(r"https?://[^\s<>\"'\]\)]+")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def verify_api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header")


def canonicalize_target(mod_type: str, value: str) -> str:
    m = mod_type.strip().lower()
    v = value.strip()
    if m == "username":
        return v.lstrip("@").lower()
    if m == "domain":
        d = v.lower().rstrip(".")
        return d[4:] if d.startswith("www.") else d
    if m == "email" and "@" in v:
        local, dom = v.lower().split("@", 1)
        dom = dom.rstrip(".")
        if dom in ("gmail.com", "googlemail.com"):
            local = local.split("+", 1)[0].replace(".", "")
        return f"{local}@{dom}"
    if m == "phone":
        try:
            parsed = phonenumbers.parse(v, "US")
            if phonenumbers.is_possible_number(parsed):
                return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        except Exception:
            pass
        return re.sub(r"\D", "", v) or v.lower()
    return v.lower()


def unwrap_short_url(url: str, max_hops: int = 3) -> str:
    current = url.strip()
    for _ in range(max_hops):
        ext = _TLD_EXTRACTOR(current)
        if ext.top_domain_under_public_suffix.lower() not in URL_SHORTENERS:
            break
        try:
            resp = _http_head(current, timeout=4)
            loc = resp.headers.get("Location")
            if not loc or resp.status_code not in (301, 302, 303, 307, 308):
                break
            next_url = urllib.parse.urljoin(current, loc)
            if not is_safe_public_url(next_url):
                break
            current = next_url
        except Exception:
            break
    return current


def _extract_root_domain(url_or_domain: str) -> Optional[str]:
    raw = url_or_domain.strip()
    if not raw:
        return None
    if raw.startswith(("http://", "https://")):
        raw = unwrap_short_url(raw)
    ext = _TLD_EXTRACTOR(raw)
    root = ext.top_domain_under_public_suffix.lower()
    if not root or "." not in root or root in LINK_IN_BIO_AGGREGATORS or root in URL_SHORTENERS:
        return None
    return root


def _make_response(
    module: str,
    query: str,
    status: str,
    confidence: str,
    verified_data: Dict[str, Any],
    extracted_pivots: Optional[List[Dict[str, str]]] = None,
    manual_dork_links: Optional[List[Dict[str, str]]] = None,
    historical_correlations: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    return {
        "module": module,
        "query": query,
        "status": status,
        "confidence": confidence,
        "verified_data": verified_data,
        "extracted_pivots": extracted_pivots or [],
        "manual_dork_links": manual_dork_links or [],
        "historical_correlations": historical_correlations or [],
    }


def _dedupe_pivots(pivots: List[Dict[str, str]]) -> List[Dict[str, str]]:
    seen: Set[Tuple[str, str]] = set()
    out: List[Dict[str, str]] = []
    for p in pivots:
        norm = canonicalize_target(p["type"], p["value"])
        key = (p["type"], norm)
        if norm and key not in seen:
            seen.add(key)
            out.append({"type": p["type"], "value": norm, "source": p["source"]})
    return out


class LookupRequest(BaseModel):
    type: str
    target: str
    pivot: bool = True
    scan_tier: str = "top"
    state: Optional[str] = None
    city: Optional[str] = None
    proxy: Optional[str] = None


# ---------------------------------------------------------------------------
# SHARED OSINT ENRICHMENT HELPERS (OPENPGP, BLUESKY, HUDSON ROCK, RDAP)
# ---------------------------------------------------------------------------
def _query_openpgp(search_term: str) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Query Ubuntu OpenPGP Keyserver & keys.openpgp.org for uid: records (names + emails)."""
    records: List[Dict[str, str]] = []
    pivots: List[Dict[str, str]] = []
    try:
        r = _http_get(f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={urllib.parse.quote(search_term)}", timeout=6)
        if r.status_code == 200:
            for line in r.text.splitlines():
                if line.startswith("uid:"):
                    parts = line.split(":")
                    uid_str = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""
                    if uid_str:
                        records.append({"uid": uid_str, "source": "keyserver.ubuntu.com"})
                        for em in EMAIL_RE.findall(uid_str):
                            pivots.append({"type": "email", "value": em, "source": "openpgp_uid"})
                        if len(records) >= 5:
                            break
    except Exception:
        pass
    if "@" in search_term:
        try:
            r2 = _http_get(f"https://keys.openpgp.org/vks/v1/by-email/{urllib.parse.quote(search_term.strip().lower())}", timeout=6)
            if r2.status_code == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in r2.text:
                records.append({"uid": search_term.strip().lower(), "source": "keys.openpgp.org", "verified_key": True})
        except Exception:
            pass
    return records, pivots


def _query_bluesky(handle: str) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, str]]]:
    """Query Bluesky AT Protocol public profile API."""
    clean = handle.strip().lstrip("@").lower()
    actor = clean if "." in clean else f"{clean}.bsky.social"
    pivots: List[Dict[str, str]] = []
    try:
        r = _http_get(f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={urllib.parse.quote(actor)}", timeout=6)
        if r.status_code != 200:
            return None, pivots
        d = r.json()
        bio = d.get("description") or ""
        actual_handle = (d.get("handle") or actor).lower()
        if not actual_handle.endswith(".bsky.social"):
            dom = _extract_root_domain(actual_handle)
            if dom:
                pivots.append({"type": "domain", "value": dom, "source": "bluesky_custom_handle"})
        for u in URL_RE.findall(bio):
            dom = _extract_root_domain(u)
            if dom:
                pivots.append({"type": "domain", "value": dom, "source": "bluesky_bio_url"})
        return {
            "handle": actual_handle,
            "display_name": d.get("displayName"),
            "bio": bio,
            "followers": d.get("followersCount"),
        }, pivots
    except Exception:
        return None, pivots


def _query_hudson_rock(kind: str, query: str) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, str]]]:
    """Query Hudson Rock free OSINT API for sanitized infostealer exposure metadata."""
    pivots: List[Dict[str, str]] = []
    endpoint = "search-by-email" if kind == "email" else "search-by-username"
    param = "email" if kind == "email" else "username"
    try:
        r = _http_get(
            f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/{endpoint}?{param}={urllib.parse.quote(query)}",
            timeout=7,
        )
        if r.status_code != 200:
            return None, pivots
        data = r.json()
        stealers = data.get("stealers") or []
        if not stealers:
            return None, pivots
        sanitized_entries: List[Dict[str, Any]] = []
        for st in stealers[:5]:
            raw_urls = st.get("top_logins") or []
            comp_domains: List[str] = []
            for u in raw_urls[:8]:
                dom = _extract_root_domain(str(u))
                if dom and dom not in comp_domains:
                    comp_domains.append(dom)
                    pivots.append({"type": "domain", "value": dom, "source": "hudson_rock_exposure"})
            sanitized_entries.append({
                "date_compromised": st.get("date_compromised"),
                "stealer_family": st.get("stealer_family"),
                "compromised_domains": comp_domains,
            })
        return {"total_exposures": len(stealers), "exposures": sanitized_entries}, pivots
    except Exception:
        return None, pivots


# ---------------------------------------------------------------------------
# 1. STRICT USERNAME & SOCIAL PROBE (WHATSMYNAME + curl_cffi)
# ---------------------------------------------------------------------------
def _probe_site_rule(site: Dict[str, Any], handle: str) -> Dict[str, str]:
    name = site.get("name", "Unknown")
    uri_tmpl = site.get("uri_check", "")
    url = uri_tmpl.replace("{account}", urllib.parse.quote(handle))
    e_code = site.get("e_code", 200)
    e_str = str(site.get("e_string") or "").replace("{account}", handle).lower()
    m_code = site.get("m_code")
    m_str = str(site.get("m_string") or "").replace("{account}", handle).lower()

    status = "blocked_or_login_wall"
    final_url = url
    try:
        resp = _http_get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True, use_cffi=True)
        final_url = str(resp.url)
        if not is_safe_public_url(final_url):
            return {"platform": name, "url": url, "final_url": "BLOCKED_UNSAFE_REDIRECT", "status": "blocked_or_login_wall"}
        final_low = final_url.lower()
        body_low = resp.text[:18000].lower()

        if resp.status_code == 429 or "rate limit" in body_low:
            status = "rate_limited"
        elif m_code and resp.status_code == m_code and (not m_str or m_str in body_low):
            status = "not_found"
        elif resp.status_code == 404:
            status = "not_found"
        elif resp.status_code in (401, 403):
            status = "blocked_or_login_wall"
        elif any(m in final_low for m in LOGIN_WALL_URL_MARKERS) or any(m in body_low for m in LOGIN_WALL_BODY_MARKERS):
            status = "blocked_or_login_wall"
        elif any(m in body_low for m in SOFT_404_MARKERS):
            status = "not_found"
        elif resp.status_code == e_code:
            if name == "Instagram" and 'property="og:title"' not in body_low:
                status = "blocked_or_login_wall"
            elif e_str and e_str not in body_low:
                status = "not_found"
            else:
                status = "verified_hit"
        else:
            status = "blocked_or_login_wall"
    except requests.Timeout:
        status = "rate_limited"
    except Exception:
        status = "blocked_or_login_wall"

    return {"platform": name, "url": url, "final_url": final_url, "status": status}


def probe_platforms_parallel(handle: str, scan_tier: str = "top") -> List[Dict[str, str]]:
    clean = canonicalize_target("username", handle)
    if not clean:
        return []
    sites = load_whatsmyname_sites(scan_tier)
    order = {"verified_hit": 0, "blocked_or_login_wall": 1, "rate_limited": 2, "not_found": 3}
    results: List[Dict[str, str]] = []
    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = [pool.submit(_probe_site_rule, s, clean) for s in sites]
        for fut in as_completed(futures):
            results.append(fut.result())
    results.sort(key=lambda r: (order.get(r["status"], 4), r["platform"]))
    return results


def _fetch_github_intel(clean: str) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, str]], bool]:
    pivots: List[Dict[str, str]] = []
    try:
        r = _http_get(f"https://api.github.com/users/{urllib.parse.quote(clean)}")
        if r.status_code in (403, 429):
            return None, pivots, True
        if r.status_code != 200:
            return None, pivots, False
        d = r.json()
        commit_emails: List[str] = []
        try:
            ev = _http_get(f"https://api.github.com/users/{urllib.parse.quote(clean)}/events/public?per_page=5")
            if ev.status_code == 200:
                for item in ev.json():
                    for c in (item.get("payload") or {}).get("commits", []):
                        em = (c.get("author") or {}).get("email", "")
                        if em and "noreply.github.com" not in em and em not in commit_emails:
                            commit_emails.append(em)
                            pivots.append({"type": "email", "value": em, "source": "github_commit"})
        except Exception:
            pass
        if d.get("email"):
            pivots.append({"type": "email", "value": d["email"], "source": "github_profile"})
        if d.get("twitter_username"):
            pivots.append({"type": "username", "value": d["twitter_username"], "source": "github_twitter"})
        if d.get("blog"):
            dom = _extract_root_domain(d["blog"])
            if dom:
                pivots.append({"type": "domain", "value": dom, "source": "github_blog"})
        return {
            "login": d.get("login"), "name": d.get("name"), "bio": d.get("bio"),
            "location": d.get("location"), "company": d.get("company"), "blog": d.get("blog"),
            "twitter": d.get("twitter_username"), "commit_emails": commit_emails,
            "created_at": d.get("created_at"), "url": d.get("html_url"),
        }, pivots, False
    except Exception:
        return None, pivots, False


def lookup_username(handle: str, include_platforms: bool = True, scan_tier: str = "top") -> Dict[str, Any]:
    clean = canonicalize_target("username", handle)
    if not clean:
        return _make_response("username", handle, "error", "low", {"error": "Empty username"})

    def _run() -> Dict[str, Any]:
        apis: Dict[str, Any] = {}
        pivots: List[Dict[str, str]] = []
        rate_limited = False

        def _do_reddit() -> None:
            try:
                r = _http_get(f"https://www.reddit.com/user/{urllib.parse.quote(clean)}/about.json", headers={"User-Agent": "auth-Suite/3.0"})
                if r.status_code == 200:
                    d = r.json().get("data", {})
                    bio = (d.get("subreddit") or {}).get("public_description", "")
                    apis["reddit"] = {
                        "name": d.get("name"), "karma": d.get("total_karma"),
                        "created_utc": datetime.datetime.fromtimestamp(d.get("created_utc", 0), tz=datetime.timezone.utc).strftime("%Y-%m-%d"),
                        "bio": bio,
                    }
                    for u in URL_RE.findall(bio):
                        dom = _extract_root_domain(u)
                        if dom:
                            pivots.append({"type": "domain", "value": dom, "source": "reddit_bio"})
            except Exception:
                pass

        def _do_keybase() -> None:
            try:
                r = _http_get(f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={urllib.parse.quote(clean)}")
                if r.status_code == 200:
                    them = r.json().get("them", [])
                    if them and them[0]:
                        proofs = them[0].get("proofs_summary", {}).get("all", [])
                        apis["keybase_proofs"] = [{"type": p.get("proof_type"), "nametag": p.get("nametag"), "url": p.get("service_url")} for p in proofs]
                        for p in proofs:
                            ptype, nt = (p.get("proof_type") or "").lower(), p.get("nametag") or ""
                            if ptype in ("twitter", "github", "reddit", "hackernews") and nt:
                                pivots.append({"type": "username", "value": nt, "source": f"keybase_{ptype}"})
                            elif ptype in ("dns", "generic_web_site") and nt:
                                dom = _extract_root_domain(nt)
                                if dom:
                                    pivots.append({"type": "domain", "value": dom, "source": "keybase_website"})
            except Exception:
                pass

        def _do_bluesky() -> None:
            bsky, bpiv = _query_bluesky(clean)
            if bsky:
                apis["bluesky"] = bsky
                pivots.extend(bpiv)

        def _do_openpgp() -> None:
            pgps, ppiv = _query_openpgp(clean)
            if pgps:
                apis["openpgp"] = pgps
                pivots.extend(ppiv)

        def _do_hudson() -> None:
            hr, hpiv = _query_hudson_rock("username", clean)
            if hr:
                apis["hudson_rock"] = hr
                pivots.extend(hpiv)

        def _do_hackernews() -> None:
            try:
                r = _http_get(f"https://hacker-news.firebaseio.com/v0/user/{urllib.parse.quote(clean)}.json")
                if r.status_code == 200 and r.json():
                    hn = r.json()
                    about = hn.get("about") or ""
                    apis["hackernews"] = {"id": hn.get("id"), "karma": hn.get("karma"), "created": hn.get("created"), "about": about[:200]}
                    for u in URL_RE.findall(about):
                        dom = _extract_root_domain(u)
                        if dom:
                            pivots.append({"type": "domain", "value": dom, "source": "hackernews_about"})
            except Exception:
                pass

        def _do_gitlab() -> None:
            try:
                r = _http_get(f"https://gitlab.com/api/v4/users?username={urllib.parse.quote(clean)}")
                if r.status_code == 200 and r.json():
                    gu = r.json()[0]
                    apis["gitlab"] = {"id": gu.get("id"), "username": gu.get("username"), "name": gu.get("name"), "url": gu.get("web_url")}
            except Exception:
                pass

        def _do_mastodon() -> None:
            try:
                acct = clean if "@" in clean else f"{clean}@{MASTODON_INSTANCE}"
                r = _http_get(f"https://{MASTODON_INSTANCE}/api/v1/accounts/lookup?acct={urllib.parse.quote(acct)}")
                if r.status_code == 200 and r.json().get("id"):
                    md = r.json()
                    apis["mastodon"] = {
                        "acct": md.get("acct"),
                        "display_name": md.get("display_name"),
                        "followers": md.get("followers_count"),
                        "url": md.get("url"),
                    }
                    for u in URL_RE.findall(md.get("note") or ""):
                        dom = _extract_root_domain(u)
                        if dom:
                            pivots.append({"type": "domain", "value": dom, "source": "mastodon_bio"})
            except Exception:
                pass

        with ThreadPoolExecutor(max_workers=9) as pool:
            gh_fut = pool.submit(_fetch_github_intel, clean)
            other_futs = [pool.submit(fn) for fn in (_do_reddit, _do_keybase, _do_bluesky, _do_openpgp, _do_hudson, _do_hackernews, _do_gitlab, _do_mastodon)]
            gh_data, gh_pivots, gh_rl = gh_fut.result()
            if gh_data:
                apis["github"] = gh_data
                pivots.extend(gh_pivots)
            rate_limited = rate_limited or gh_rl
            for fut in other_futs:
                fut.result()

        platforms = probe_platforms_parallel(clean, scan_tier=scan_tier) if include_platforms else []
        verified_hits = sum(1 for p in platforms if p["status"] == "verified_hit")
        if any(p["status"] == "rate_limited" for p in platforms):
            rate_limited = True

        status = "rate_limited" if (rate_limited and not apis and verified_hits == 0) else ("ok" if (apis or verified_hits > 0) else "partial")
        conf = "high" if apis else ("medium" if verified_hits > 0 else "low")
        q_enc = urllib.parse.quote(clean)
        dorks = [
            {"label": "WhatsMyName Multi-Site", "url": f"https://whatsmyname.app/?q={q_enc}"},
            {"label": "InstantUsername", "url": f"https://instantusername.com/?q={q_enc}"},
            {"label": "Google Exact Handle", "url": f"https://www.google.com/search?q=%22{q_enc}%22"},
        ]
        hist = query_historical_correlations([("username", clean)])
        return _make_response(
            "username", clean, status, conf,
            {"apis": apis, "platforms": platforms, "verified_hit_count": verified_hits, "scan_tier": scan_tier, "tls_spoofing": HAS_CURL_CFFI},
            _dedupe_pivots(pivots), dorks, hist,
        )

    return cached_call(f"username:{clean}:{include_platforms}:{scan_tier}", _run)


# ---------------------------------------------------------------------------
# 2. INSTAGRAM & DISCORD & PHONE
# ---------------------------------------------------------------------------
def lookup_instagram(target: str) -> Dict[str, Any]:
    m = re.match(r"^(?:https?://)?(?:www\.)?instagram\.com/([A-Za-z0-9._]+)/?", target.strip(), re.IGNORECASE)
    if m:
        handle = canonicalize_target("username", m.group(1))
    elif target.lower().startswith("ig:"):
        handle = canonicalize_target("username", target.split(":", 1)[1])
    else:
        handle = canonicalize_target("username", target)

    def _run() -> Dict[str, Any]:
        url = f"https://www.instagram.com/{urllib.parse.quote(handle)}/"
        probe = _probe_site_rule(FALLBACK_WMN_SITES[4], handle)
        verified_data: Dict[str, Any] = {"handle": handle, "profile_url": url, "probe_status": probe["status"], "final_url": probe["final_url"]}
        pivots: List[Dict[str, str]] = []

        if probe["status"] == "verified_hit":
            try:
                resp = _http_get(url, allow_redirects=True, use_cffi=True)
                desc_m = re.search(r'<meta\s+(?:name|property)="(?:og:)?description"\s+content="([^"]+)"', resp.text, re.IGNORECASE)
                if desc_m:
                    desc_txt = desc_m.group(1).strip()
                    verified_data["bio_meta"] = desc_txt
                    mentions = sorted(set(re.findall(r"@([A-Za-z0-9._]{2,30})", desc_txt)))
                    ext_urls = sorted(set(URL_RE.findall(desc_txt)))
                    verified_data["mentioned_handles"] = mentions
                    verified_data["external_urls"] = ext_urls
                    for mh in mentions:
                        if mh.lower() != handle:
                            pivots.append({"type": "username", "value": mh, "source": "instagram_bio_mention"})
                    for eu in ext_urls:
                        dom = _extract_root_domain(eu)
                        if dom:
                            pivots.append({"type": "domain", "value": dom, "source": "instagram_bio_url"})
            except Exception:
                pass
            pivots.append({"type": "username", "value": handle, "source": "instagram_handle"})

        status_map = {"verified_hit": ("ok", "medium"), "not_found": ("ok", "high"), "blocked_or_login_wall": ("blocked", "low"), "rate_limited": ("rate_limited", "low")}
        mod_status, conf = status_map.get(probe["status"], ("partial", "low"))
        q_enc = urllib.parse.quote(handle)
        dorks = [
            {"label": "Open Instagram Profile", "url": url},
            {"label": "Google IG Bio & Tags", "url": f"https://www.google.com/search?q=site:instagram.com+%22{q_enc}%22"},
            {"label": "Linktree / Bio Links", "url": f"https://www.google.com/search?q=%22{q_enc}%22+(site:linktr.ee+OR+site:beacons.ai+OR+site:bio.link)"},
            {"label": "Wayback Machine Archive", "url": f"https://web.archive.org/web/*/instagram.com/{q_enc}*"},
        ]
        hist = query_historical_correlations([("instagram", handle), ("username", handle)])
        return _make_response("instagram", handle, mod_status, conf, verified_data, _dedupe_pivots(pivots), dorks, hist)

    return cached_call(f"instagram:{handle}", _run)


def lookup_discord(user_id: str) -> Dict[str, Any]:
    clean_id = user_id.strip()
    if not clean_id.isdigit() or not (17 <= len(clean_id) <= 20):
        return _make_response("discord", user_id, "error", "low", {"error": "Discord ID must be a 17-20 digit numeric snowflake"})

    def _run() -> Dict[str, Any]:
        sf = int(clean_id)
        ts_ms = (sf >> 22) + 1420070400000
        created_utc = datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        verified: Dict[str, Any] = {"id": clean_id, "created_utc": created_utc}
        pivots: List[Dict[str, str]] = []
        discovered_username: Optional[str] = None

        try:
            jr = _http_get(f"https://japi.rest/discord/v1/user/{clean_id}")
            if jr.status_code == 200:
                jdata = (jr.json() or {}).get("data") or {}
                if jdata.get("username"):
                    discovered_username = jdata.get("username")
                    av_hash = jdata.get("avatar")
                    av_url = (
                        f"https://cdn.discordapp.com/avatars/{clean_id}/{av_hash}.png"
                        if av_hash
                        else None
                    )
                    verified["discord_profile"] = {
                        "username": discovered_username,
                        "global_name": jdata.get("global_name"),
                        "discriminator": jdata.get("discriminator"),
                        "avatar_url": jdata.get("avatarURL") or av_url,
                        "banner_url": jdata.get("bannerURL"),
                        "public_flags": jdata.get("public_flags"),
                        "bot": bool(jdata.get("bot")),
                    }
        except Exception:
            pass
        try:
            lan = _http_get(f"https://api.lanyard.rest/v1/users/{clean_id}")
            if lan.status_code == 200 and lan.json().get("success"):
                ld = lan.json().get("data", {})
                du = ld.get("discord_user") or {}
                if not discovered_username:
                    discovered_username = du.get("username")
                verified["lanyard"] = {"status": ld.get("discord_status"), "username": du.get("username"), "global_name": du.get("global_name")}
        except Exception:
            pass

        if discovered_username:
            pivots.append({"type": "username", "value": discovered_username, "source": "discord_username"})
        dorks = [
            {"label": "Discord.id Lookup", "url": f"https://discord.id/?prefill={clean_id}"},
            {"label": "DiscordLookup.com", "url": f"https://discordlookup.com/user/{clean_id}"},
            {"label": "Google Search Discord ID", "url": f"https://www.google.com/search?q=%22{clean_id}%22"},
        ]
        hist = query_historical_correlations([("discord", clean_id)])
        return _make_response("discord", clean_id, "ok", "high" if discovered_username else "medium", verified, _dedupe_pivots(pivots), dorks, hist)

    return cached_call(f"discord:{clean_id}", _run)


def lookup_phone(raw_phone: str) -> Dict[str, Any]:
    digits = re.sub(r"\D", "", raw_phone)
    local_10 = digits[1:] if (len(digits) == 11 and digits.startswith("1")) else digits
    area_code = local_10[:3] if len(local_10) == 10 else None
    formatted = f"({local_10[:3]}) {local_10[3:6]}-{local_10[6:]}" if len(local_10) == 10 else raw_phone.strip()
    dashed = f"{local_10[:3]}-{local_10[3:6]}-{local_10[6:]}" if len(local_10) == 10 else digits
    region_name = US_AREA_CODES.get(area_code, "Unknown / International") if area_code else "Unknown"

    e164 = None
    valid_num = False
    line_type = "UNKNOWN"
    carrier_hint = ""
    timezones: List[str] = []

    try:
        parsed = phonenumbers.parse(raw_phone, "US")
        valid_num = phonenumbers.is_valid_number(parsed)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        formatted = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
        ntype = phonenumbers.number_type(parsed)
        type_names = {
            phonenumbers.PhoneNumberType.MOBILE: "MOBILE",
            phonenumbers.PhoneNumberType.FIXED_LINE: "FIXED_LINE",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
            phonenumbers.PhoneNumberType.VOIP: "VOIP",
            phonenumbers.PhoneNumberType.TOLL_FREE: "TOLL_FREE",
        }
        line_type = type_names.get(ntype, "OTHER")
        carrier_hint = pn_carrier.name_for_number(parsed, "en") or ""
        geo_desc = pn_geocoder.description_for_number(parsed, "en")
        if geo_desc:
            region_name = geo_desc
        timezones = list(pn_timezone.time_zones_for_number(parsed))
    except Exception:
        pass

    npi_phone_matches: List[Dict[str, Any]] = []
    sec_phone_mentions: List[Dict[str, Any]] = []
    caller_id_hits: List[Dict[str, Any]] = []
    caller_id_blocked: List[str] = []
    pivots: List[Dict[str, str]] = []

    def _do_phone_npi() -> None:
        if len(local_10) != 10:
            return
        try:
            r = _http_get(
                f"https://npiregistry.cms.hhs.gov/api/?version=2.1&telephone_number={urllib.parse.quote(dashed)}&limit=5",
                timeout=6,
            )
            if r.status_code == 200:
                for doc in (r.json().get("results") or [])[:5]:
                    b = doc.get("basic") or {}
                    a = (doc.get("addresses") or [{}])[0]
                    nm = b.get("organization_name") or f"{b.get('first_name', '')} {b.get('last_name', '')}".strip()
                    addr = ", ".join(p for p in (a.get("address_1"), a.get("city"), a.get("state"), a.get("postal_code")) if p)
                    if nm:
                        npi_phone_matches.append({
                            "name": nm,
                            "credential": b.get("credential") or b.get("enumeration_type"),
                            "address": addr,
                        })
                        if addr:
                            pivots.append({"type": "address", "value": addr, "source": "npi_phone_registry"})
        except Exception:
            pass

    def _do_phone_sec() -> None:
        if len(local_10) != 10:
            return
        try:
            r = _http_get(
                f"https://efts.sec.gov/LATEST/search-index?q=%22{urllib.parse.quote(dashed)}%22",
                headers={"User-Agent": SEC_EDGAR_USER_AGENT},
                timeout=6,
            )
            if r.status_code == 200:
                for item in ((r.json().get("hits") or {}).get("hits") or [])[:4]:
                    src = item.get("_source") or {}
                    ent = ", ".join(src.get("display_names") or []) or src.get("entity_name")
                    if ent:
                        sec_phone_mentions.append({"entity": ent, "form": src.get("form"), "file_date": src.get("file_date")})
        except Exception:
            pass

    def _do_phone_dir() -> None:
        if not ENABLE_HEADLESS_SCRAPE or len(local_10) != 10:
            return
        proxy = get_proxy_url() or None
        for pname, purl in (
            ("FastPeopleSearch", f"https://www.fastpeoplesearch.com/{dashed}"),
            ("TruePeopleSearch", f"https://www.truepeoplesearch.com/results?phoneno={digits}"),
        ):
            try:
                res = scraper.TieredScraper.fetch_tier2_cffi(purl, proxy_url=proxy, timeout=6)
                if res.get("status_code") == 200 and not res.get("blocked_by_waf"):
                    body = res.get("body", "")
                    title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
                    title_txt = re.sub(r"\s+", " ", title_m.group(1)).strip() if title_m else ""
                    if title_txt and "just a moment" not in title_txt.lower() and "cloudflare" not in title_txt.lower():
                        caller_id_hits.append({"source": pname, "summary": title_txt[:180], "url": purl})
                elif res.get("blocked_by_waf"):
                    caller_id_blocked.append(pname)
            except Exception:
                pass

    with ThreadPoolExecutor(max_workers=3) as pool:
        for f in [pool.submit(_do_phone_npi), pool.submit(_do_phone_sec), pool.submit(_do_phone_dir)]:
            f.result()

    verified: Dict[str, Any] = {
        "digits": digits,
        "e164": e164,
        "valid_format": valid_num,
        "formatted": formatted,
        "area_code": area_code,
        "line_type": line_type,
        "carrier_hint": carrier_hint or "Unavailable",
        "timezones": timezones,
        "region_label": "Original Issuing Region (Subject to Number Porting/VoIP)",
        "original_issuing_region": region_name,
    }
    if npi_phone_matches:
        verified["npi_phone_matches"] = npi_phone_matches
    if sec_phone_mentions:
        verified["sec_phone_mentions"] = sec_phone_mentions
    if caller_id_hits:
        verified["possible_owners"] = caller_id_hits
    elif caller_id_blocked:
        verified["caller_id_status"] = f"{', '.join(caller_id_blocked)} protected by anti-bot/CAPTCHA; use External Links below."

    d_fmt = urllib.parse.quote(f'"{formatted}" OR "{dashed}" OR "{digits}"')
    dorks = [
        {"label": "TruePeopleSearch Reverse Phone", "url": f"https://www.truepeoplesearch.com/results?phoneno={digits}"},
        {"label": "FastPeopleSearch Phone", "url": f"https://www.fastpeoplesearch.com/{dashed}"},
        {"label": "Whitepages Reverse Phone", "url": f"https://www.whitepages.com/phone/1-{dashed}"},
        {"label": "USPhonebook Reverse Lookup", "url": f"https://www.usphonebook.com/{dashed}"},
        {"label": "SpyDialer Caller ID", "url": "https://www.spydialer.com/"},
        {"label": "NumLookup", "url": "https://www.numlookup.com/"},
        {"label": "WhatsApp Check (wa.me)", "url": f"https://wa.me/{digits}"},
        {"label": "Telegram Check (t.me)", "url": f"https://t.me/+{digits}"},
        {"label": "Google All Formats", "url": f"https://www.google.com/search?q={d_fmt}"},
    ]
    phone_variants = list(dict.fromkeys([
        v for v in (e164, digits, local_10, formatted, dashed, raw_phone.strip().lower()) if v
    ]))
    hist = query_historical_correlations([("phone", pv) for pv in phone_variants])
    phone_edges: List[Tuple[str, str, str, str, str, str, str]] = []
    pk = e164 or digits
    for nm in npi_phone_matches:
        phone_edges.append(("phone", pk, "name", nm["name"].lower(), "npi_registered_phone", "npi", "high"))
        if nm.get("address"):
            phone_edges.append(("phone", pk, "address", nm["address"].lower(), "npi_registered_address", "npi", "high"))
    for sm in sec_phone_mentions:
        phone_edges.append(("phone", pk, "sec_entity", sm["entity"].lower(), "sec_filing_phone", "sec_edgar", "high"))
    if phone_edges:
        record_graph_edges(phone_edges, ingestion_type="live_lookup", source_mode="live_lookup", confidence_tier="confirmed_api")

    conf = "high" if (npi_phone_matches or sec_phone_mentions or caller_id_hits) else ("medium" if valid_num else "low")
    return _make_response("phone", raw_phone, "ok", conf, verified, pivots, dorks, hist)


# ---------------------------------------------------------------------------
# 3. DOMAIN LOOKUP (DoH + SPF + RDAP + crt.sh SUBDOMAIN ORIGIN + WAYBACK CDX)
# ---------------------------------------------------------------------------
def _detect_cloud_hosting(text: str) -> Optional[str]:
    low = (text or "").lower()
    for kw in CLOUD_HOSTING_KEYWORDS:
        if kw in low:
            return kw.upper() if len(kw) <= 3 else kw.title()
    return None


def _query_urlscan(query_str: str) -> List[Dict[str, Any]]:
    """Query urlscan.io search API for historical scans and page IPs/ASNs."""
    out: List[Dict[str, Any]] = []
    try:
        hdrs = {"API-Key": URLSCAN_API_KEY} if URLSCAN_API_KEY else None
        r = _http_get(f"https://urlscan.io/api/v1/search/?q={urllib.parse.quote(query_str)}&size=5", headers=hdrs, timeout=6)
        if r.status_code == 200:
            for item in (r.json().get("results") or [])[:5]:
                page = item.get("page") or {}
                out.append({
                    "url": page.get("url"),
                    "ip": page.get("ip"),
                    "asn": page.get("asn"),
                    "country": page.get("country"),
                    "result": item.get("result"),
                })
    except Exception:
        pass
    return out


def _query_abuseipdb(ip: str) -> Dict[str, Any]:
    """Query AbuseIPDB v2 check endpoint (cleanly gated on ABUSEIPDB_API_KEY)."""
    if not ABUSEIPDB_API_KEY:
        return {"configured": False, "note": "Set ABUSEIPDB_API_KEY to enable AbuseIPDB checks."}
    try:
        r = _http_get(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90",
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            timeout=6,
        )
        if r.status_code == 200:
            d = r.json().get("data") or {}
            return {
                "configured": True,
                "abuse_confidence_score": d.get("abuseConfidenceScore"),
                "total_reports": d.get("totalReports"),
                "usage_type": d.get("usageType"),
                "isp": d.get("isp"),
            }
    except Exception:
        pass
    return {"configured": True, "error": "AbuseIPDB request failed"}


def _query_rdap(kind: str, target: str) -> Dict[str, Any]:
    """Query rdap.org for creation date, registrar/org, and abuse email."""
    out: Dict[str, Any] = {}
    try:
        r = _http_get(f"https://rdap.org/{kind}/{urllib.parse.quote(target)}", timeout=6)
        if r.status_code != 200:
            return out
        d = r.json()
        for ev in d.get("events") or []:
            if ev.get("eventAction") in ("registration", "last changed"):
                out[ev["eventAction"]] = str(ev.get("eventDate", ""))[:10]
        abuse_emails: List[str] = []
        for ent in d.get("entities") or []:
            roles = ent.get("roles") or []
            vcard = (ent.get("vcardArray") or [None, []])[1]
            fn = next((item[3] for item in vcard if isinstance(item, list) and item[0] == "fn"), None)
            if "registrar" in roles and fn:
                out["registrar"] = fn
            if "abuse" in roles:
                for item in vcard:
                    if isinstance(item, list) and item[0] == "email" and item[3]:
                        abuse_emails.append(str(item[3]))
        if abuse_emails:
            out["abuse_contacts"] = sorted(set(abuse_emails))
    except Exception:
        pass
    return out


def _query_hackertarget_hosts(domain: str) -> Dict[str, List[str]]:
    """Query HackerTarget free hostsearch for live subdomain -> IP pairs."""
    out: Dict[str, List[str]] = {}
    try:
        r = _http_get(f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}", timeout=6)
        if r.status_code == 200 and "error" not in r.text[:80].lower() and "api count exceeded" not in r.text.lower():
            for line in r.text.splitlines():
                if "," in line:
                    sub, ip = line.split(",", 1)
                    sub, ip = sub.strip().lower(), ip.strip()
                    if sub.endswith(domain) and is_public_ip(ip):
                        out.setdefault(sub, []).append(ip)
    except Exception:
        pass
    return out


def _query_otx_passive_dns(domain: str) -> Tuple[Set[str], List[Dict[str, str]]]:
    """Query AlienVault OTX Passive DNS (no API key) for historical & active hostnames/IPs."""
    subs: Set[str] = set()
    records: List[Dict[str, str]] = []
    try:
        r = _http_get(f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns", timeout=7)
        if r.status_code == 200:
            for item in (r.json().get("passive_dns") or [])[:60]:
                host = (item.get("hostname") or "").strip().lower()
                addr = (item.get("address") or "").strip()
                rtype = item.get("record_type") or ""
                if host and host.endswith(domain) and "*" not in host:
                    subs.add(host)
                if addr and rtype in ("A", "AAAA"):
                    records.append({"hostname": host, "address": addr, "type": rtype, "last": str(item.get("last", ""))[:10]})
    except Exception:
        pass
    return subs, records[:20]


def _query_reverse_ip_domains(ip: str) -> List[str]:
    """Find other domains co-hosted on the same IP via HackerTarget reverse IP lookup."""
    domains: List[str] = []
    try:
        r = _http_get(f"https://api.hackertarget.com/reverseiplookup/?q={urllib.parse.quote(ip)}", timeout=6)
        if r.status_code == 200 and "error" not in r.text[:80].lower() and "api count exceeded" not in r.text.lower():
            for line in r.text.splitlines():
                d = line.strip().lower()
                if "." in d and " " not in d:
                    domains.append(d)
    except Exception:
        pass
    return domains[:30]


def lookup_domain(domain: str) -> Dict[str, Any]:
    d = canonicalize_target("domain", domain)

    def _run() -> Dict[str, Any]:
        verified: Dict[str, Any] = {
            "domain": d, "whois": {}, "rdap": {}, "dns": {}, "subdomains": [],
            "subdomain_ips": {}, "passive_dns": [], "wayback_snapshots": [],
        }
        pivots: List[Dict[str, str]] = []
        all_subs: Set[str] = set()
        ht_map: Dict[str, List[str]] = {}
        otx_recs: List[Dict[str, str]] = []

        def _do_whois() -> None:
            # Run RDAP first (fast HTTPS); only fall back to port-43 WHOIS if RDAP has no registrar
            rd = _query_rdap("domain", d)
            verified["rdap"] = rd
            if rd.get("registrar") and rd.get("registration"):
                return
            try:
                w = whois.whois(d)

                def _fmt(v: Any) -> str:
                    if isinstance(v, list) and v:
                        v = v[0]
                    return v.strftime("%Y-%m-%d") if isinstance(v, datetime.datetime) else str(v or "")

                verified["whois"] = {"registrar": w.registrar, "created": _fmt(w.creation_date), "expires": _fmt(w.expiration_date), "org": w.org, "country": w.country}
            except Exception as exc:
                verified["whois"]["error"] = str(exc)

        def _do_rdap() -> None:
            pass

        def _do_dns() -> None:
            spf_cidrs: List[str] = []
            for rtype in ("A", "AAAA", "MX", "NS", "CNAME", "TXT"):
                vals = _doh_query(d, rtype)
                verified["dns"][rtype] = vals
                if rtype == "A":
                    for ip_val in vals:
                        if is_public_ip(ip_val):
                            pivots.append({"type": "ip", "value": ip_val, "source": "domain_a_record"})
                elif rtype == "CNAME":
                    for cn in vals:
                        if cn.endswith(".github.io"):
                            pivots.append({"type": "username", "value": cn.removesuffix(".github.io").split(".")[-1], "source": "cname_github_io"})
                        elif cn.endswith(".myshopify.com"):
                            pivots.append({"type": "username", "value": cn.removesuffix(".myshopify.com").split(".")[-1], "source": "cname_myshopify"})
                elif rtype == "MX":
                    for mx_host in vals:
                        if not any(mp in mx_host for mp in MAJOR_MX_PROVIDERS):
                            for mx_ip in _doh_query(mx_host, "A"):
                                if is_public_ip(mx_ip):
                                    pivots.append({"type": "ip", "value": mx_ip, "source": f"self_hosted_mx:{mx_host}"})
                elif rtype == "TXT":
                    for txt_val in vals:
                        if "v=spf1" in txt_val.lower():
                            for cidr in re.findall(r"\bip4:(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)\b", txt_val):
                                spf_cidrs.append(cidr)
                                base_ip = cidr.split("/")[0]
                                if is_public_ip(base_ip):
                                    pivots.append({"type": "ip", "value": base_ip, "source": "spf_ip4"})
            if spf_cidrs:
                verified["spf_cidrs"] = spf_cidrs

            dmarc_vals = _doh_query(f"_dmarc.{d}", "TXT")
            verified["dns"]["DMARC"] = dmarc_vals
            for dm in dmarc_vals:
                for rua_em in re.findall(r"mailto:([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", dm, re.IGNORECASE):
                    pivots.append({"type": "email", "value": rua_em, "source": "dmarc_rua"})

        def _do_crtsh() -> None:
            try:
                crt = _http_get(f"https://crt.sh/?q=%25.{d}&output=json", timeout=8)
                if crt.status_code == 200:
                    for e in crt.json()[:120]:
                        for n in str(e.get("name_value", "")).splitlines():
                            n = n.strip().lower()
                            if "*" not in n and n.endswith(d):
                                all_subs.add(n)
            except Exception:
                pass

        def _do_hackertarget() -> None:
            nonlocal ht_map
            ht_map = _query_hackertarget_hosts(d)
            all_subs.update(ht_map.keys())

        def _do_otx() -> None:
            nonlocal otx_recs
            osubs, orecs = _query_otx_passive_dns(d)
            all_subs.update(osubs)
            otx_recs = orecs

        def _do_wayback() -> None:
            try:
                wb = _http_get(
                    f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(d)}&output=json&limit=10&fl=timestamp,original,statuscode",
                    timeout=7,
                )
                if wb.status_code == 200:
                    rows = wb.json()
                    if isinstance(rows, list) and len(rows) > 1:
                        verified["wayback_snapshots"] = [{"timestamp": r[0], "url": r[1], "status": r[2]} for r in rows[1:]]
            except Exception:
                pass

        def _do_urlscan() -> None:
            us_hits = _query_urlscan(f"domain:{d}")
            if us_hits:
                verified["urlscan"] = us_hits

        # Stage 1: Run all intelligence collectors in parallel
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(fn) for fn in (_do_whois, _do_rdap, _do_dns, _do_crtsh, _do_hackertarget, _do_otx, _do_wayback, _do_urlscan)]
            for f in futs:
                f.result()

        # Stage 2: Probe common subdomains + resolve ALL discovered subdomains concurrently via DoH
        candidates = sorted(all_subs | {f"{pfx}.{d}" for pfx in COMMON_SUBDOMAIN_PROBE})[:45]
        sub_ip_map: Dict[str, List[str]] = {k: list(v) for k, v in ht_map.items()}
        with ThreadPoolExecutor(max_workers=12) as pool:
            fut_map = {pool.submit(_doh_query, sub, "A"): sub for sub in candidates}
            for fut in as_completed(fut_map):
                sub = fut_map[fut]
                try:
                    ips = [ip for ip in fut.result() if is_public_ip(ip)]
                    if ips:
                        all_subs.add(sub)
                        sub_ip_map[sub] = sorted(set(sub_ip_map.get(sub, []) + ips))
                        for ip_val in ips:
                            pivots.append({"type": "ip", "value": ip_val, "source": f"subdomain:{sub}"})
                except Exception:
                    pass

        verified["subdomains"] = sorted(all_subs)
        verified["subdomain_ips"] = sub_ip_map
        verified["passive_dns"] = otx_recs

        ns_text = " ".join(verified["dns"].get("NS", [])) + " " + str(verified["whois"].get("registrar", ""))
        cloud_tag = _detect_cloud_hosting(ns_text)
        if cloud_tag:
            verified["infrastructure_tag"] = f"Cloud / Shared Hosting Infrastructure ({cloud_tag})"

        dorks = [
            {"label": "crt.sh SSL Certificates", "url": f"https://crt.sh/?q={urllib.parse.quote(d)}"},
            {"label": "Shodan Domain Search", "url": f"https://www.shodan.io/search?query={urllib.parse.quote(d)}"},
            {"label": "VirusTotal", "url": f"https://www.virustotal.com/gui/domain/{urllib.parse.quote(d)}"},
            {"label": "Wayback Machine", "url": f"https://web.archive.org/web/*/{urllib.parse.quote(d)}"},
        ]
        conf = "high" if verified["dns"].get("A") or verified["rdap"] or verified["whois"].get("registrar") else "low"
        return _make_response("domain", d, "ok", conf, verified, _dedupe_pivots(pivots), dorks, query_historical_correlations([("domain", d)]))

    return cached_call(f"domain:{d}", _run)


# ---------------------------------------------------------------------------
# 4. EMAIL LOOKUP (DISIFY, GITHUB, GRAVATAR, OPENPGP, HUDSON ROCK)
# ---------------------------------------------------------------------------
def lookup_email(email: str) -> Dict[str, Any]:
    if "@" not in email:
        return _make_response("email", email, "error", "low", {"error": "Invalid email format"})
    em = canonicalize_target("email", email)

    def _run() -> Dict[str, Any]:
        local_part, domain = em.split("@", 1)
        verified: Dict[str, Any] = {"email": email.strip().lower(), "canonical_email": em, "domain": domain}
        pivots: List[Dict[str, str]] = []

        if domain not in COMMON_EMAIL_PROVIDERS:
            pivots.append({"type": "domain", "value": domain, "source": "custom_email_domain"})

        try:
            d = _http_get(f"https://www.disify.com/api/email/{urllib.parse.quote(em)}")
            if d.status_code == 200:
                verified["disify"] = d.json()
        except Exception:
            pass

        try:
            gh = _http_get(f"https://api.github.com/search/users?q={urllib.parse.quote(email.strip().lower())}")
            if gh.status_code == 200:
                items = [{"login": u.get("login"), "url": u.get("html_url")} for u in gh.json().get("items", [])[:5]]
                verified["github_matches"] = items
                for it in items:
                    if it.get("login"):
                        pivots.append({"type": "username", "value": it["login"], "source": "github_email_match"})
        except Exception:
            pass

        md5 = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
        try:
            gr = _http_get(f"https://www.gravatar.com/{md5}.json")
            if gr.status_code == 200:
                entry = gr.json().get("entry", [{}])[0]
                verified["gravatar"] = {"display_name": entry.get("displayName"), "preferred_username": entry.get("preferredUsername"), "profile_url": entry.get("profileUrl")}
                if entry.get("preferredUsername"):
                    pivots.append({"type": "username", "value": entry["preferredUsername"], "source": "gravatar_username"})
        except Exception:
            pass

        pgps, ppiv = _query_openpgp(email.strip().lower())
        if pgps:
            verified["openpgp"] = pgps
            pivots.extend(ppiv)

        hr, hpiv = _query_hudson_rock("email", email.strip().lower())
        if hr:
            verified["hudson_rock"] = hr
            pivots.extend(hpiv)

        if not any(p["type"] == "username" for p in pivots):
            pivots.append({"type": "username", "value": local_part, "source": "email_local_part"})

        q_enc = urllib.parse.quote(email.strip().lower())
        dorks = [
            {"label": "Epieos Email OSINT", "url": f"https://epieos.com/?q={q_enc}"},
            {"label": "Have I Been Pwned", "url": "https://haveibeenpwned.com/"},
            {"label": "IntelX Search", "url": f"https://intelx.io/?s={q_enc}"},
            {"label": "Google Exact Email", "url": f"https://www.google.com/search?q=%22{q_enc}%22"},
        ]
        conf = "high" if (verified.get("github_matches") or verified.get("gravatar") or verified.get("hudson_rock")) else "medium"
        return _make_response("email", email.strip().lower(), "ok", conf, verified, _dedupe_pivots(pivots), dorks, query_historical_correlations([("email", em)]))

    return cached_call(f"email:{em}", _run)


# ---------------------------------------------------------------------------
# 5. IP LOOKUP (HTTPS ipwho.is + RDAP + PTR VIA DoH + SHODAN)
# ---------------------------------------------------------------------------
def _fetch_ip_geo_https(ip: str) -> Dict[str, Any]:
    global _IP_API_BLOCKED_UNTIL
    key = f"ipgeo:{ip}"
    cached = cache_get(key)
    if cached is not None:
        return cached

    try:
        r = _http_get(f"https://ipwho.is/{ip}")
        if r.status_code == 200:
            d = r.json()
            if d.get("success"):
                conn = d.get("connection") or {}
                sec = d.get("security") or {}
                normalized = {
                    "source": "ipwho.is (HTTPS)", "country": d.get("country"), "region": d.get("region"), "city": d.get("city"),
                    "isp": conn.get("isp"), "org": conn.get("org"), "asn": f"AS{conn.get('asn')}" if conn.get("asn") else None,
                    "mobile": d.get("type") == "mobile",
                    "proxy": bool(sec.get("proxy") or sec.get("vpn") or sec.get("tor")),
                    "hosting": bool(sec.get("hosting")),
                }
                cache_set(key, normalized)
                return normalized
    except Exception:
        pass

    with _IP_API_LOCK:
        if time.monotonic() < _IP_API_BLOCKED_UNTIL:
            return {"_rate_limited": True}

    try:
        r = _http_get(f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,mobile,proxy,hosting,query")
        x_rl, x_ttl = r.headers.get("X-Rl"), r.headers.get("X-Ttl")
        if r.status_code == 429 or (x_rl is not None and int(x_rl) <= 0):
            with _IP_API_LOCK:
                _IP_API_BLOCKED_UNTIL = time.monotonic() + (int(x_ttl) if (x_ttl and x_ttl.isdigit()) else 60)
            if r.status_code == 429:
                return {"_rate_limited": True}
        if r.status_code == 200 and r.json().get("status") == "success":
            data = r.json()
            normalized = {
                "source": "ip-api.com", "country": data.get("country"), "region": data.get("regionName"), "city": data.get("city"),
                "isp": data.get("isp"), "org": data.get("org"), "asn": data.get("as"),
                "mobile": bool(data.get("mobile")), "proxy": bool(data.get("proxy")), "hosting": bool(data.get("hosting")),
            }
            cache_set(key, normalized)
            return normalized
    except Exception as exc:
        return {"_error": str(exc)}
    return {"_error": "IP geolocation unavailable"}


def _is_cdn_org(isp_or_org: str) -> Optional[str]:
    low = (isp_or_org or "").lower()
    for cdn in CDN_PROVIDERS:
        if cdn in low:
            return cdn.title()
    return None


def lookup_ip(ip: str) -> Dict[str, Any]:
    clean = ip.strip()
    if not is_public_ip(clean):
        return _make_response("ip", clean, "blocked", "high", {"error": "Blocked private, loopback, link-local, or reserved IP (SSRF guardrail)"})

    def _run() -> Dict[str, Any]:
        verified: Dict[str, Any] = {"ip": clean}
        status = "ok"
        geo_box: Dict[str, Any] = {}

        def _do_ptr() -> None:
            try:
                rev = ipaddress.ip_address(clean).reverse_pointer
                ptrs = _doh_query(rev, "PTR")
                verified["ptr"] = ptrs[0] if ptrs else None
            except Exception:
                verified["ptr"] = None

        def _do_rdap_ip() -> None:
            verified["rdap"] = _query_rdap("ip", clean)

        def _do_geo() -> None:
            geo_box.update(_fetch_ip_geo_https(clean))

        def _do_shodan() -> None:
            try:
                s = _http_get(f"https://internetdb.shodan.io/{clean}")
                if s.status_code == 200:
                    sd = s.json()
                    vulns = sd.get("vulns") or []
                    verified["shodan"] = {
                        "ports": sd.get("ports") or [], "hostnames": sd.get("hostnames") or [],
                        "tags": sd.get("tags") or [], "potential_cves_unconfirmed": vulns,
                        "cve_note": "Potential version-based vulnerabilities (not confirmed exploits)" if vulns else "None listed",
                    }
            except Exception:
                pass

        def _do_urlscan_ip() -> None:
            us_ip = _query_urlscan(f"ip:{clean}")
            if us_ip:
                verified["urlscan"] = us_ip

        def _do_revip() -> None:
            co_hosted = _query_reverse_ip_domains(clean)
            if co_hosted:
                verified["co_hosted_domains"] = co_hosted

        with ThreadPoolExecutor(max_workers=6) as pool:
            for f in [pool.submit(fn) for fn in (_do_ptr, _do_rdap_ip, _do_geo, _do_shodan, _do_urlscan_ip, _do_revip)]:
                f.result()

        geo = geo_box
        if geo.get("_rate_limited"):
            status = "rate_limited"
            verified["geo_error"] = "Rate limit reached on IP geolocation provider"
        elif geo.get("_error"):
            verified["geo_error"] = geo["_error"]
        else:
            is_proxy, is_hosting, is_mobile = bool(geo.get("proxy")), bool(geo.get("hosting")), bool(geo.get("mobile"))
            verified["geo_provider"] = geo.get("source")
            verified["network_flags"] = {"mobile": is_mobile, "proxy": is_proxy, "hosting": is_hosting}
            verified["isp"], verified["org"], verified["asn"] = geo.get("isp"), geo.get("org"), geo.get("asn")

            isp_org = f"{geo.get('isp', '')} {geo.get('org', '')} {geo.get('asn', '')}"
            cdn_name = _is_cdn_org(isp_org)
            cloud_name = _detect_cloud_hosting(isp_org)

            if cdn_name:
                verified["infrastructure_tag"] = f"CDN Edge Node ({cdn_name})"
            elif cloud_name:
                verified["infrastructure_tag"] = f"Cloud / Shared Hosting Infrastructure ({cloud_name})"
            elif is_proxy or is_hosting:
                verified["infrastructure_tag"] = "VPN / Proxy / Datacenter Infrastructure"

            if is_proxy or is_hosting or cloud_name or cdn_name:
                verified["geolocation_note"] = (
                    "Exclusive-owner / residential geolocation suppressed: IP belongs to Proxy, Datacenter, CDN, or Cloud/Shared Hosting. "
                    f"Server/Exit Country: {geo.get('country', '?')}"
                )
            else:
                verified["geolocation"] = {"country": geo.get("country"), "region": geo.get("region"), "city": geo.get("city")}

        verified["abuseipdb"] = _query_abuseipdb(clean)

        dorks = [
            {"label": "Shodan Host", "url": f"https://www.shodan.io/host/{clean}"},
            {"label": "VirusTotal IP", "url": f"https://www.virustotal.com/gui/ip-address/{clean}"},
            {"label": "BGP.he.net ASN", "url": f"https://bgp.he.net/ip/{clean}"},
        ]
        conf = "high" if ("network_flags" in verified or "shodan" in verified) else "low"
        return _make_response("ip", clean, status, conf, verified, [], dorks, query_historical_correlations([("ip", clean)]))

    return cached_call(f"ip:{clean}", _run)


# ---------------------------------------------------------------------------
# 6. VIN, ADDRESS, NAME LOOKUPS
# ---------------------------------------------------------------------------
def lookup_vin(vin: str) -> Dict[str, Any]:
    v = vin.strip().upper()

    def _run() -> Dict[str, Any]:
        verified: Dict[str, Any] = {"vin": v}
        status = "ok"
        try:
            r = _http_get(f"https://vpic.nhtsa.dot.gov/api/vehicles/decodevinvalues/{v}?format=json", timeout=8)
            if r.status_code == 200:
                res = r.json().get("Results", [{}])[0]
                yr, mk, md = res.get("ModelYear"), res.get("Make"), res.get("Model")
                verified["vehicle"] = {
                    "year": yr, "make": mk, "model": md, "body": res.get("BodyClass"),
                    "type": res.get("VehicleType"), "country": res.get("PlantCountry"),
                    "engine_cylinders": res.get("EngineCylinders"), "fuel": res.get("FuelTypePrimary"),
                }
                if yr and mk and md:
                    rec = _http_get(f"https://api.nhtsa.gov/recalls/recallsByVehicle?make={urllib.parse.quote(mk)}&model={urllib.parse.quote(md)}&modelYear={yr}")
                    if rec.status_code == 200:
                        verified["safety_recalls_count"] = rec.json().get("Count", 0)
            else:
                status = "partial"
        except Exception as exc:
            status = "error"
            verified["error"] = str(exc)

        dorks = [
            {"label": "NICB Theft/Salvage Check", "url": "https://www.nicb.org/vincheck"},
            {"label": "NHTSA Recalls", "url": f"https://www.nhtsa.gov/recalls?vin={v}"},
            {"label": "iSeeCars History", "url": f"https://www.iseecars.com/vin#{v}"},
        ]
        return _make_response("vin", v, status, "high" if verified.get("vehicle", {}).get("make") else "low", verified, [], dorks, query_historical_correlations([("vin", v)]))

    return cached_call(f"vin:{v}", _run)


def _query_sec_edgar(query: str) -> List[Dict[str, Any]]:
    """Query SEC EDGAR full-text search index + data.sec.gov submissions with compliant User-Agent."""
    hits: List[Dict[str, Any]] = []
    try:
        r = _http_get(
            f"https://efts.sec.gov/LATEST/search-index?q=%22{urllib.parse.quote(query)}%22",
            headers={"User-Agent": SEC_EDGAR_USER_AGENT},
            timeout=7,
        )
        if r.status_code == 200:
            for item in (r.json().get("hits") or {}).get("hits", [])[:5]:
                src = item.get("_source") or {}
                ciks = src.get("ciks") or []
                entry: Dict[str, Any] = {
                    "entity": ", ".join(src.get("display_names") or []) or src.get("entity_name"),
                    "form": src.get("form"),
                    "file_date": src.get("file_date"),
                    "ciks": ciks,
                }
                if len(hits) == 0 and ciks:
                    try:
                        cik_pad = str(ciks[0]).zfill(10)
                        sub = _http_get(
                            f"https://data.sec.gov/submissions/CIK{cik_pad}.json",
                            headers={"User-Agent": SEC_EDGAR_USER_AGENT},
                            timeout=6,
                        )
                        if sub.status_code == 200:
                            sd = sub.json()
                            entry["sic_description"] = sd.get("sicDescription")
                            entry["state_of_incorp"] = sd.get("stateOfIncorporation")
                            entry["tickers"] = sd.get("tickers") or []
                    except Exception:
                        pass
                hits.append(entry)
    except Exception:
        pass
    return hits


def _query_courtlistener(query: str) -> List[Dict[str, Any]]:
    """Query CourtListener RECAP federal court docket search API."""
    hits: List[Dict[str, Any]] = []
    try:
        hdrs = {"Authorization": f"Token {COURTLISTENER_API_TOKEN}"} if COURTLISTENER_API_TOKEN else None
        r = _http_get(
            f"https://www.courtlistener.com/api/rest/v3/search/?q=%22{urllib.parse.quote(query)}%22&type=r",
            headers=hdrs,
            timeout=7,
        )
        if r.status_code == 200:
            for item in (r.json().get("results") or [])[:5]:
                hits.append({
                    "case_name": item.get("caseName"),
                    "docket_number": item.get("docketNumber"),
                    "court": item.get("court"),
                    "date_filed": item.get("dateFiled"),
                    "url": f"https://www.courtlistener.com{item.get('absolute_url', '')}" if item.get("absolute_url") else None,
                })
    except Exception:
        pass
    return hits


def _extract_listing_from_html(html_text: str, source_name: str, url: str) -> Optional[Dict[str, Any]]:
    """Extract property price, specs, description, and photo URLs from public JSON-LD / OpenGraph / Next.js data."""
    if not html_text:
        return None
    info: Dict[str, Any] = {"source": source_name, "url": url}
    photos: List[str] = []

    # 1. JSON-LD blocks
    for m in re.finditer(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', html_text, re.S | re.I):
        try:
            blob = json.loads(m.group(1).strip())
            items = blob if isinstance(blob, list) else [blob]
            for obj in items:
                if not isinstance(obj, dict):
                    continue
                if obj.get("name") and not info.get("headline"):
                    info["headline"] = obj.get("name")
                if obj.get("description") and not info.get("description"):
                    info["description"] = str(obj.get("description"))[:320]
                if obj.get("numberOfRooms") and not info.get("beds"):
                    info["beds"] = obj.get("numberOfRooms")
                if obj.get("floorSize") and isinstance(obj.get("floorSize"), dict):
                    info["sqft"] = obj["floorSize"].get("value")
                offers = obj.get("offers")
                if isinstance(offers, dict) and offers.get("price"):
                    info["price"] = f"${offers.get('price'):,}" if isinstance(offers.get("price"), (int, float)) else str(offers.get("price"))
                img = obj.get("image")
                if isinstance(img, str) and img.startswith("http"):
                    photos.append(img)
                elif isinstance(img, list):
                    photos.extend([u for u in img if isinstance(u, str) and u.startswith("http")][:10])
        except Exception:
            pass

    # 2. __NEXT_DATA__ (Zillow / Next.js public listing payload)
    nd_m = re.search(r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>(.*?)</script>', html_text, re.S | re.I)
    if nd_m:
        raw_nd = nd_m.group(1)
        for key, lbl in (
            (r'"zestimate"\s*:\s*(\d+)', "zestimate"),
            (r'"price"\s*:\s*(\d+)', "price"),
            (r'"bedrooms"\s*:\s*([\d.]+)', "beds"),
            (r'"bathrooms"\s*:\s*([\d.]+)', "baths"),
            (r'"livingArea"\s*:\s*(\d+)', "sqft"),
            (r'"yearBuilt"\s*:\s*(\d{4})', "year_built"),
            (r'"homeStatus"\s*:\s*"([^"]+)"', "status"),
            (r'"homeType"\s*:\s*"([^"]+)"', "home_type"),
        ):
            if lbl not in info:
                mm = re.search(key, raw_nd)
                if mm:
                    val = mm.group(1)
                    if lbl in ("price", "zestimate") and val.isdigit():
                        info[lbl] = f"${int(val):,}"
                    else:
                        info[lbl] = val
        for pm in re.findall(r'https://photos\.zillowstatic\.com/fp/[A-Za-z0-9_-]+\.(?:jpg|jpeg|webp)', raw_nd):
            if pm not in photos:
                photos.append(pm)
            if len(photos) >= 10:
                break

    # 3. OpenGraph fallback
    og_img = re.search(r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']', html_text, re.I)
    if og_img and og_img.group(1).startswith("http") and og_img.group(1) not in photos:
        photos.append(og_img.group(1))
    og_desc = re.search(r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\']([^"\']+)["\']', html_text, re.I)
    if og_desc and not info.get("description"):
        info["description"] = og_desc.group(1)[:320]

    # Deduplicate photos
    dedup_photos: List[str] = []
    for p in photos:
        if p not in dedup_photos:
            dedup_photos.append(p)
        if len(dedup_photos) >= 8:
            break
    if dedup_photos:
        info["photos"] = dedup_photos

    return info if len(info) > 2 else None


def _fetch_property_listing_details(address_str: str) -> Dict[str, Any]:
    """Attempt passive Tier-2 (curl_cffi) public property lookup on Redfin/Zillow; never bypasses CAPTCHAs."""
    proxy = get_proxy_url() or None
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", address_str.strip()).strip("-")
    blocked_sources: List[str] = []

    # 1. Redfin autocomplete -> listing page
    try:
        ac_url = f"https://www.redfin.com/stingray/do/location-autocomplete?location={urllib.parse.quote(address_str)}&v=2"
        ac = scraper.TieredScraper.fetch_tier2_cffi(ac_url, proxy_url=proxy, timeout=6)
        if ac.get("status_code") == 200 and not ac.get("blocked_by_waf"):
            txt = ac.get("body", "")
            if txt.startswith("{}&&"):
                txt = txt[4:]
            m_url = re.search(r'"url"\s*:\s*"(/[^"]+/home/\d+)"', txt)
            if m_url:
                rf_url = f"https://www.redfin.com{m_url.group(1)}"
                pg = scraper.TieredScraper.fetch_tier2_cffi(rf_url, proxy_url=proxy, timeout=7)
                if pg.get("status_code") == 200 and not pg.get("blocked_by_waf"):
                    parsed = _extract_listing_from_html(pg.get("body", ""), "Redfin", rf_url)
                    if parsed:
                        return {"status": "ok", "listing": parsed}
                else:
                    blocked_sources.append("Redfin")
        elif ac.get("blocked_by_waf"):
            blocked_sources.append("Redfin")
    except Exception:
        pass

    # 2. Zillow public home page
    try:
        z_url = f"https://www.zillow.com/homes/{slug}_rb/"
        zg = scraper.TieredScraper.fetch_tier2_cffi(z_url, proxy_url=proxy, timeout=7)
        if zg.get("status_code") == 200 and not zg.get("blocked_by_waf"):
            parsed = _extract_listing_from_html(zg.get("body", ""), "Zillow", zg.get("url") or z_url)
            if parsed:
                return {"status": "ok", "listing": parsed}
        elif zg.get("blocked_by_waf"):
            blocked_sources.append("Zillow")
    except Exception:
        pass

    if blocked_sources:
        return {
            "status": "blocked_by_waf",
            "note": f"{', '.join(blocked_sources)} protected by anti-bot/CAPTCHA; use External Links below to view photos & pricing directly.",
        }
    return {"status": "no_public_listing_found"}


def lookup_address(address: str) -> Dict[str, Any]:
    clean = address.strip()

    def _run() -> Dict[str, Any]:
        matches: List[Dict[str, Any]] = []
        address_parts: Dict[str, Any] = {}
        census_info: Dict[str, Any] = {}
        nearby_places: List[str] = []
        listing_res: Dict[str, Any] = {}
        arc_res: Optional[Dict[str, Any]] = None
        fec_residents: List[Dict[str, Any]] = []
        npi_registrants: List[Dict[str, Any]] = []
        sec_entities: List[Dict[str, Any]] = []
        resident_dir_hits: List[Dict[str, Any]] = []
        resident_dir_blocked: List[str] = []
        addr_pivots: List[Dict[str, str]] = []
        status = "ok"

        def _do_nominatim() -> None:
            nonlocal status
            try:
                r = _http_get(
                    f"https://nominatim.openstreetmap.org/search?q={urllib.parse.quote(clean)}&format=json&addressdetails=1&extratags=1&limit=3",
                    headers={"User-Agent": "auth-Suite/3.1"},
                    timeout=7,
                )
                if r.status_code == 429:
                    status = "rate_limited"
                elif r.status_code == 200:
                    data = r.json()
                    for m in data:
                        matches.append({
                            "display_name": m.get("display_name"),
                            "lat": m.get("lat"),
                            "lon": m.get("lon"),
                            "type": m.get("type"),
                            "category": m.get("class"),
                            "boundingbox": m.get("boundingbox"),
                        })
                    if data and isinstance(data[0].get("address"), dict):
                        address_parts.update(data[0]["address"])
            except Exception:
                status = "partial"

        def _do_census() -> None:
            try:
                r = _http_get(
                    f"https://geocoding.geo.census.gov/geocoder/geographies/onelineaddress?address={urllib.parse.quote(clean)}&benchmark=Public_AR_Current&vintage=Current_Current&format=json",
                    timeout=7,
                )
                if r.status_code == 200:
                    am = (r.json().get("result") or {}).get("addressMatches") or []
                    if am:
                        top = am[0]
                        geos = top.get("geographies") or {}
                        tracts = geos.get("Census Tracts") or []
                        counties = geos.get("Counties") or []
                        cds = geos.get("118th Congressional Districts") or geos.get("Congressional Districts") or []
                        census_info["matched_address"] = top.get("matchedAddress")
                        if counties:
                            census_info["county"] = counties[0].get("NAME")
                        if tracts:
                            census_info["census_tract"] = tracts[0].get("NAME")
                        if cds:
                            census_info["congressional_district"] = cds[0].get("NAME")
            except Exception:
                pass

        def _do_listing() -> None:
            listing_res.update(_fetch_property_listing_details(clean))

        def _do_arcgis() -> None:
            nonlocal arc_res
            if ARCGIS_PROPERTY_URL:
                arc_res = scraper.query_arcgis_property(clean, arcgis_url=ARCGIS_PROPERTY_URL, proxy_url=get_proxy_url() or None)

        def _do_sec_addr() -> None:
            street_only = clean.split(",")[0].strip()
            if len(street_only) < 5:
                return
            try:
                r = _http_get(
                    f"https://efts.sec.gov/LATEST/search-index?q=%22{urllib.parse.quote(street_only)}%22",
                    headers={"User-Agent": SEC_EDGAR_USER_AGENT},
                    timeout=6,
                )
                if r.status_code == 200:
                    for item in ((r.json().get("hits") or {}).get("hits") or [])[:5]:
                        src = item.get("_source") or {}
                        ent = ", ".join(src.get("display_names") or []) or src.get("entity_name")
                        if ent:
                            sec_entities.append({"entity": ent, "form": src.get("form"), "file_date": src.get("file_date")})
            except Exception:
                pass

        def _do_resident_dir() -> None:
            if not ENABLE_HEADLESS_SCRAPE:
                return
            proxy = get_proxy_url() or None
            q_enc = urllib.parse.quote(clean)
            for pname, purl in (
                ("TruePeopleSearch", f"https://www.truepeoplesearch.com/resultaddress?streetaddress={q_enc}"),
                ("FastPeopleSearch", f"https://www.fastpeoplesearch.com/address/{re.sub(r'[^a-zA-Z0-9]+', '-', clean).strip('-')}"),
            ):
                try:
                    res = scraper.TieredScraper.fetch_tier2_cffi(purl, proxy_url=proxy, timeout=6)
                    if res.get("status_code") == 200 and not res.get("blocked_by_waf"):
                        body = res.get("body", "")
                        title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
                        title_txt = re.sub(r"\s+", " ", title_m.group(1)).strip() if title_m else ""
                        if title_txt and "just a moment" not in title_txt.lower() and "cloudflare" not in title_txt.lower():
                            resident_dir_hits.append({"source": pname, "summary": title_txt[:180], "url": purl})
                    elif res.get("blocked_by_waf"):
                        resident_dir_blocked.append(pname)
                except Exception:
                    pass

        with ThreadPoolExecutor(max_workers=6) as pool:
            for f in [pool.submit(fn) for fn in (_do_nominatim, _do_census, _do_listing, _do_arcgis, _do_sec_addr, _do_resident_dir)]:
                f.result()

        # Cross-reference FEC donors & CMS NPI licensees using parsed street/city/state/zip
        street_part = " ".join(p for p in (address_parts.get("house_number"), address_parts.get("road")) if p) or clean.split(",")[0].strip()
        city_part = address_parts.get("city") or address_parts.get("town") or address_parts.get("village") or ""
        state_part = (address_parts.get("ISO3166-2-lvl4") or "").split("-")[-1] or ""
        zip_part = (address_parts.get("postcode") or "").split("-")[0]

        def _do_fec_addr() -> None:
            if not street_part or not state_part:
                return
            try:
                url = (
                    f"https://api.open.fec.gov/v1/schedules/schedule_a/?contributor_state={urllib.parse.quote(state_part)}"
                    f"&api_key=DEMO_KEY&per_page=100"
                )
                if zip_part:
                    url += f"&contributor_zip={urllib.parse.quote(zip_part)}"
                elif city_part:
                    url += f"&contributor_city={urllib.parse.quote(city_part.upper())}"
                r = _http_get(url, timeout=6)
                if r.status_code == 200:
                    st_tokens = [t for t in re.findall(r"[a-z0-9]+", street_part.lower()) if t not in ("n", "s", "e", "w", "ne", "nw", "se", "sw", "st", "ave", "rd", "ln", "dr", "blvd", "ct", "pl", "way")]
                    house_num = st_tokens[0] if st_tokens and st_tokens[0].isdigit() else ""
                    road_tok = st_tokens[1] if len(st_tokens) > 1 else (st_tokens[0] if st_tokens else "")
                    seen_n: Set[str] = set()
                    for row in (r.json().get("results") or []):
                        c_street = (row.get("contributor_street_1") or "").lower()
                        c_tokens = re.findall(r"[a-z0-9]+", c_street)
                        if house_num and house_num not in c_tokens:
                            continue
                        if road_tok and road_tok not in c_street:
                            continue
                        nm = (row.get("contributor_name") or "").strip()
                        if nm and nm.lower() not in seen_n:
                            seen_n.add(nm.lower())
                            fec_residents.append({
                                "name": nm,
                                "employer": row.get("contributor_employer"),
                                "occupation": row.get("contributor_occupation"),
                                "street": row.get("contributor_street_1"),
                                "date": row.get("contribution_receipt_date"),
                            })
            except Exception:
                pass

        def _do_npi_addr() -> None:
            if not (zip_part or (city_part and state_part)):
                return
            try:
                url = "https://npiregistry.cms.hhs.gov/api/?version=2.1&address_purpose=LOCATION&limit=10"
                if zip_part:
                    url += f"&postal_code={urllib.parse.quote(zip_part)}"
                if city_part:
                    url += f"&city={urllib.parse.quote(city_part)}"
                if state_part:
                    url += f"&state={urllib.parse.quote(state_part)}"
                r = _http_get(url, timeout=6)
                if r.status_code == 200:
                    st_low = street_part.lower()
                    for doc in (r.json().get("results") or []):
                        b = doc.get("basic") or {}
                        for a in (doc.get("addresses") or []):
                            a1 = (a.get("address_1") or "").lower()
                            if st_low and st_low[:8] in a1:
                                nm = b.get("organization_name") or f"{b.get('first_name', '')} {b.get('last_name', '')}".strip()
                                ph = a.get("telephone_number")
                                npi_registrants.append({
                                    "name": nm,
                                    "credential": b.get("credential") or b.get("enumeration_type"),
                                    "address": a.get("address_1"),
                                    "phone": ph,
                                })
                                if ph:
                                    addr_pivots.append({"type": "phone", "value": ph, "source": "npi_address_phone"})
                                break
            except Exception:
                pass

        with ThreadPoolExecutor(max_workers=2) as pool2:
            for f in [pool2.submit(_do_fec_addr), pool2.submit(_do_npi_addr)]:
                f.result()

        # Nearby landmarks via OpenStreetMap Overpass if coordinates resolved
        if matches and matches[0].get("lat") and matches[0].get("lon"):
            try:
                lat, lon = matches[0]["lat"], matches[0]["lon"]
                ov_q = f'[out:json][timeout:5];(node["name"](around:350,{lat},{lon});way["name"]["building"](around:250,{lat},{lon}););out center 12;'
                ov = _http_get(f"https://overpass-api.de/api/interpreter?data={urllib.parse.quote(ov_q)}", timeout=6)
                if ov.status_code == 200:
                    for el in (ov.json().get("elements") or [])[:12]:
                        tags = el.get("tags") or {}
                        nm = tags.get("name")
                        kind = tags.get("amenity") or tags.get("shop") or tags.get("leisure") or tags.get("building") or ""
                        if nm:
                            lbl = f"{nm} ({kind})" if kind and kind != "yes" else nm
                            if lbl not in nearby_places:
                                nearby_places.append(lbl)
            except Exception:
                pass

        verified: Dict[str, Any] = {"matches": matches}
        if address_parts:
            verified["address_components"] = address_parts
        if census_info:
            verified["census_info"] = census_info
        if nearby_places:
            verified["nearby_places"] = nearby_places[:10]
        if listing_res.get("listing"):
            verified["property_listing"] = listing_res["listing"]
        elif listing_res.get("status"):
            verified["property_listing_status"] = listing_res.get("note") or listing_res.get("status")
        if fec_residents:
            verified["fec_residents"] = fec_residents
        if npi_registrants:
            verified["npi_registrants"] = npi_registrants
        if sec_entities:
            verified["sec_entities"] = sec_entities
        if resident_dir_hits:
            verified["associated_residents"] = resident_dir_hits
        elif resident_dir_blocked:
            verified["resident_directory_status"] = f"{', '.join(resident_dir_blocked)} protected by anti-bot/CAPTCHA; use External Links below."

        addr_variants = list(dict.fromkeys([
            v.lower() for v in (
                clean,
                census_info.get("matched_address"),
                f"{street_part}, {city_part}, {state_part}".strip(", ") if street_part and city_part else None,
            ) if v
        ]))
        prior_hist = query_historical_correlations([("address", av) for av in addr_variants])
        addr_edges: List[Tuple[str, str, str, str, str, str, str]] = []
        for fr in fec_residents[:6]:
            addr_edges.append(("name", fr["name"].lower(), "address", clean.lower(), "fec_resident_filing", "fec", "high"))
        for nr in npi_registrants[:6]:
            addr_edges.append(("name", nr["name"].lower(), "address", clean.lower(), "npi_registered_location", "npi", "high"))
            if nr.get("phone"):
                addr_edges.append(("phone", canonicalize_target("phone", nr["phone"]), "address", clean.lower(), "npi_location_phone", "npi", "high"))
        for se in sec_entities[:5]:
            addr_edges.append(("sec_entity", se["entity"].lower(), "address", clean.lower(), "sec_filing_address", "sec_edgar", "high"))
        if arc_res is not None:
            verified["arcgis_property"] = arc_res
            for rec in (arc_res.get("records") or [])[:5]:
                owner = str(rec.get("OWNER") or rec.get("OWNER_NAME") or "").strip()
                if owner:
                    addr_edges.append(("name", owner.lower(), "address", clean.lower(), "property_owner", "arcgis", "high"))
        if addr_edges:
            record_graph_edges(addr_edges, ingestion_type="live_lookup", source_mode="live_lookup", confidence_tier="confirmed_api")

        q_enc = urllib.parse.quote(clean)
        slug = re.sub(r"[^a-zA-Z0-9]+", "-", clean).strip("-")
        dorks = [
            {"label": "Zillow Property & Photos", "url": f"https://www.zillow.com/homes/{slug}_rb/"},
            {"label": "Redfin Property Estimate", "url": f"https://www.redfin.com/stingray/do/location-autocomplete?location={q_enc}"},
            {"label": "Realtor.com Search", "url": f"https://www.realtor.com/realestateandhomes-search/{slug}"},
            {"label": "Google Maps & Street View", "url": f"https://www.google.com/maps/search/{q_enc}"},
            {"label": "TruePeopleSearch Residents", "url": f"https://www.truepeoplesearch.com/resultaddress?streetaddress={q_enc}"},
            {"label": "FastPeopleSearch Residents", "url": f"https://www.fastpeoplesearch.com/address/{slug}"},
            {"label": "CyberBackgroundChecks Address", "url": f"https://www.cyberbackgroundchecks.com/address/{slug}"},
            {"label": "Regrid Parcel Map", "url": "https://app.regrid.com/us"},
            {"label": "County Property / Deed Dork", "url": f"https://www.google.com/search?q=%22{q_enc}%22+property+OR+assessor+OR+deed"},
        ]
        if matches and matches[0].get("lat") and matches[0].get("lon"):
            lat, lon = matches[0]["lat"], matches[0]["lon"]
            dorks.insert(3, {"label": "Google Street View (Exact Coords)", "url": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat},{lon}"})
        return _make_response("address", clean, status, "high" if (matches or census_info or listing_res.get("listing") or fec_residents or npi_registrants) else "low", verified, addr_pivots, dorks, prior_hist)

    return cached_call(f"address:{clean.lower()}", _run)


def lookup_name(name: str, state: Optional[str] = None, city: Optional[str] = None) -> Dict[str, Any]:
    clean = name.strip()
    st_f = (state or "").strip().upper() or None
    ct_f = (city or "").strip() or None

    def _run() -> Dict[str, Any]:
        fec_hits: List[Dict[str, Any]] = []
        npi_hits: List[Dict[str, Any]] = []
        wiki_hits: List[str] = []
        sec_hits: List[Dict[str, Any]] = []
        court_hits: List[Dict[str, Any]] = []
        portal_checks: List[Dict[str, Any]] = []

        def _do_fec() -> None:
            try:
                url = f"https://api.open.fec.gov/v1/schedules/schedule_a/?contributor_name={urllib.parse.quote(clean)}&api_key=DEMO_KEY&per_page=5"
                if st_f:
                    url += f"&contributor_state={urllib.parse.quote(st_f)}"
                if ct_f:
                    url += f"&contributor_city={urllib.parse.quote(ct_f.upper())}"
                fec = _http_get(url, timeout=7)
                if fec.status_code == 200:
                    for r in fec.json().get("results", []):
                        fec_hits.append({"name": r.get("contributor_name"), "city": r.get("contributor_city"), "state": r.get("contributor_state"), "employer": r.get("contributor_employer"), "occupation": r.get("contributor_occupation")})
            except Exception:
                pass

        def _do_npi() -> None:
            parts = clean.split()
            if len(parts) < 2:
                return
            try:
                url = f"https://npiregistry.cms.hhs.gov/api/?version=2.1&first_name={urllib.parse.quote(parts[0])}&last_name={urllib.parse.quote(parts[-1])}&limit=5"
                if st_f:
                    url += f"&state={urllib.parse.quote(st_f)}"
                if ct_f:
                    url += f"&city={urllib.parse.quote(ct_f)}"
                npi = _http_get(url)
                if npi.status_code == 200:
                    for doc in npi.json().get("results", [])[:5]:
                        b, a = doc.get("basic", {}), (doc.get("addresses") or [{}])[0]
                        npi_hits.append({"name": f"{b.get('first_name', '')} {b.get('last_name', '')}".strip(), "credential": b.get("credential"), "city": a.get("city"), "state": a.get("state")})
            except Exception:
                pass

        def _do_wiki() -> None:
            try:
                wk = _http_get(f"https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={urllib.parse.quote(clean)}&format=json&srlimit=2")
                if wk.status_code == 200:
                    wiki_hits.extend(h.get("title", "") for h in wk.json().get("query", {}).get("search", []))
            except Exception:
                pass

        def _do_sec() -> None:
            sec_hits.extend(_query_sec_edgar(clean))

        def _do_court() -> None:
            court_hits.extend(_query_courtlistener(clean))

        def _do_portals() -> None:
            if not ENABLE_HEADLESS_SCRAPE:
                return
            q_enc = urllib.parse.quote(clean)
            portal_checks.append(
                scraper.scrape_portal_graceful("OpenCorporates", f"https://opencorporates.com/companies?q={q_enc}", proxy_url=get_proxy_url() or None, use_playwright=False)
            )

        with ThreadPoolExecutor(max_workers=6) as pool:
            for f in [pool.submit(_do_fec), pool.submit(_do_npi), pool.submit(_do_wiki), pool.submit(_do_sec), pool.submit(_do_court), pool.submit(_do_portals)]:
                f.result()

        distinct_locations = {f"{h.get('city', '')},{h.get('state', '')}" for h in (fec_hits + npi_hits) if h.get("city") or h.get("state")}
        collision = len(distinct_locations) > 1 or (len(fec_hits) + len(npi_hits)) > 2

        verified: Dict[str, Any] = {
            "filters": {"state": st_f, "city": ct_f},
            "common_name_collision_warning": collision,
            "collision_note": "Multiple distinct individuals/locations matched. Refine with City/State filters." if collision else "No multi-location collision detected in sampled records.",
            "fec_donors": fec_hits,
            "npi_medical": npi_hits,
            "sec_edgar_filings": sec_hits,
            "courtlistener_recap": court_hits,
            "wikipedia": wiki_hits,
            "portal_automation": portal_checks,
        }
        if ARCGIS_PROPERTY_URL:
            verified["arcgis_property"] = scraper.query_arcgis_property(clean, arcgis_url=ARCGIS_PROPERTY_URL, proxy_url=get_proxy_url() or None)

        prior_hist = query_historical_correlations([("name", clean.lower())])
        api_edges: List[Tuple[str, str, str, str, str, str, str]] = []
        for fh in fec_hits[:5]:
            loc = ", ".join(p for p in (fh.get("city"), fh.get("state")) if p)
            if loc:
                api_edges.append(("name", clean.lower(), "address", loc.lower(), "fec_donor_location", "fec", "medium" if collision else "high"))
            emp = (fh.get("employer") or "").strip()
            if emp and emp.upper() not in ("NONE", "N/A", "RETIRED", "SELF-EMPLOYED", "NOT EMPLOYED"):
                api_edges.append(("name", clean.lower(), "employer", emp.lower(), "fec_employer", "fec", "medium" if collision else "high"))
        for nh in npi_hits[:5]:
            loc = ", ".join(p for p in (nh.get("city"), nh.get("state")) if p)
            if loc:
                api_edges.append(("name", clean.lower(), "address", loc.lower(), "npi_practice_location", "npi", "medium" if collision else "high"))
            cred = (nh.get("credential") or "").strip()
            if cred:
                api_edges.append(("name", clean.lower(), "npi_credential", cred.lower(), "npi_license", "npi", "high"))
        for sh in sec_hits[:5]:
            ent = (sh.get("entity") or "").strip()
            if ent:
                api_edges.append(("name", clean.lower(), "sec_entity", ent.lower(), "sec_edgar_filing", "sec_edgar", "high"))
        for ch in court_hits[:5]:
            dk = (ch.get("docket_number") or ch.get("case_name") or "").strip()
            if dk:
                api_edges.append(("name", clean.lower(), "court_docket", dk.lower(), "courtlistener_recap", "courtlistener", "high"))
        if api_edges:
            record_graph_edges(
                api_edges,
                ingestion_type="live_lookup",
                source_mode="live_lookup",
                confidence_tier="heuristic_match" if collision else "confirmed_api",
            )

        q_enc = urllib.parse.quote(clean)
        dorks = [
            {"label": "TruePeopleSearch", "url": f"https://www.truepeoplesearch.com/results?name={q_enc}"},
            {"label": "FastPeopleSearch", "url": f"https://www.fastpeoplesearch.com/name/{q_enc.replace('%20', '-')}"},
            {"label": "CourtListener Dockets", "url": f"https://www.courtlistener.com/?q=%22{q_enc}%22"},
            {"label": "OpenCorporates", "url": f"https://opencorporates.com/companies?q={q_enc}"},
            {"label": "Legacy.com Obituaries", "url": f"https://www.legacy.com/search?query={q_enc}"},
            {"label": "FamilySearch Genealogy", "url": f"https://www.familysearch.org/search/record/results?q.givenName={q_enc}"},
        ]
        has_hits = bool(fec_hits or npi_hits or wiki_hits or sec_hits or court_hits)
        conf = "medium" if has_hits and not collision else "low"
        return _make_response("name", clean, "ok", conf, verified, [], dorks, prior_hist)

    return cached_call(f"name:{clean.lower()}:{st_f}:{ct_f}", _run)


# ---------------------------------------------------------------------------
# 7. AUTO-CHAINING RECURSIVE PIVOT ENGINE + CORROBORATION + SQLITE GRAPH
# ---------------------------------------------------------------------------
def _dispatch_single_module(
    search_type: str, target: str, scan_tier: str = "top", state: Optional[str] = None, city: Optional[str] = None
) -> Dict[str, Any]:
    st = search_type.strip().lower()
    if st == "username":
        return lookup_username(target, include_platforms=True, scan_tier=scan_tier)
    if st == "instagram":
        return lookup_instagram(target)
    if st in ("discord", "discord id"):
        return lookup_discord(target)
    if st == "phone":
        return lookup_phone(target)
    if st == "email":
        return lookup_email(target)
    if st == "name":
        return lookup_name(target, state=state, city=city)
    if st == "address":
        return lookup_address(target)
    if st == "vin":
        return lookup_vin(target)
    if st == "domain":
        return lookup_domain(target)
    if st == "ip":
        return lookup_ip(target)
    raise HTTPException(status_code=400, detail=f"Unsupported search type: {search_type}")


def run_recursive_lookup(
    search_type: str,
    target: str,
    pivot: bool = True,
    max_hops: int = 2,
    scan_tier: str = "top",
    state: Optional[str] = None,
    city: Optional[str] = None,
) -> Dict[str, Any]:
    initial = _dispatch_single_module(search_type, target, scan_tier=scan_tier, state=state, city=city)
    init_key = (initial["module"], canonicalize_target(initial["module"], initial["query"]))
    visited: Set[Tuple[str, str]] = {init_key}
    results: List[Dict[str, Any]] = [initial]
    pivot_chain: List[str] = [f"{initial['module']}:{initial['query']}"]
    corroboration_sources: Dict[Tuple[str, str], Set[str]] = {init_key: {"seed"}}
    graph_edges: List[Tuple[str, str, str, str, str, str, str]] = []

    if not pivot:
        fresh_hist = query_historical_correlations([init_key])
        initial["historical_correlations"] = fresh_hist
        return {
            "initial": initial,
            "hops_executed": 0,
            "pivot_chain": pivot_chain,
            "results": results,
            "historical_correlations": fresh_hist,
        }

    frontier: List[Tuple[str, str, str, Dict[str, str]]] = [
        (initial["module"], canonicalize_target(initial["module"], initial["query"]), f"{initial['module']}:{initial['query']}", p)
        for p in initial.get("extracted_pivots", [])
    ]

    hops_executed = 0
    for _hop in range(max_hops):
        tasks: List[Tuple[str, str, str, str, str, str]] = []
        for p_mod, p_val, parent_label, pv in frontier:
            ptype, pval = pv["type"], canonicalize_target(pv["type"], pv["value"])
            if not pval:
                continue
            mod_target: Optional[str] = None
            if ptype == "domain":
                if pval in LINK_IN_BIO_AGGREGATORS or pval in URL_SHORTENERS:
                    continue
                mod_target = "domain"
            elif ptype == "username":
                mod_target = "username"
            elif ptype == "email":
                mod_target = "email"
            elif ptype == "ip":
                if not is_public_ip(pval):
                    pivot_chain.append(f"{parent_label} -> blocked_private_ip:{pval}")
                    continue
                geo = _fetch_ip_geo_https(pval)
                cdn_name = _is_cdn_org(f"{geo.get('isp', '')} {geo.get('org', '')}")
                if cdn_name:
                    pivot_chain.append(f"{parent_label} -> skipped_cdn_ip:{pval} ({cdn_name})")
                    continue
                mod_target = "ip"

            if mod_target:
                key = (mod_target, pval)
                corroboration_sources.setdefault(key, set()).add(f"{parent_label}:{pv.get('source', '')}")
                graph_edges.append((p_mod, p_val, mod_target, pval, pv.get("source", "PIVOT"), p_mod, "medium"))
                if key not in visited:
                    visited.add(key)
                    tasks.append((p_mod, p_val, parent_label, mod_target, pval, pv.get("source", "PIVOT")))

        if not tasks:
            break

        hops_executed += 1
        next_frontier: List[Tuple[str, str, str, Dict[str, str]]] = []
        with ThreadPoolExecutor(max_workers=6) as pool:
            fut_map = {
                pool.submit(_dispatch_single_module, mtype, val, scan_tier): (parent_lbl, mtype, val)
                for _pm, _pv, parent_lbl, mtype, val, _src in tasks[:6]
            }
            for fut in as_completed(fut_map):
                parent_lbl, mtype, val = fut_map[fut]
                try:
                    sub_res = fut.result()
                    results.append(sub_res)
                    node_lbl = f"{mtype}:{val}"
                    pivot_chain.append(f"{parent_lbl} -> {node_lbl}")
                    for npv in sub_res.get("extracted_pivots", []):
                        next_frontier.append((mtype, val, node_lbl, npv))
                except Exception:
                    pass
        frontier = next_frontier

    # Upgrade confidence to HIGH when >= 2 independent pivot branches corroborate an entity
    for res in results:
        k = (res["module"], canonicalize_target(res["module"], res["query"]))
        sources = corroboration_sources.get(k, set())
        if len(sources) >= 2:
            res["confidence"] = "high"
            res["verified_data"]["corroborated_by_multiple_paths"] = sorted(sources)

    # Query prior historical correlations BEFORE persisting current edges, then persist
    all_entities = [(r["module"], canonicalize_target(r["module"], r["query"])) for r in results]
    historical = query_historical_correlations(all_entities)
    record_graph_edges(graph_edges)

    return {
        "initial": initial,
        "hops_executed": hops_executed,
        "pivot_chain": pivot_chain,
        "results": results,
        "historical_correlations": historical,
    }


# ---------------------------------------------------------------------------
# FASTAPI ROUTES
# ---------------------------------------------------------------------------
@app.get("/")
def root() -> Dict[str, Any]:
    return {
        "service": "auth API",
        "version": "3.0.0",
        "status": "online",
        "ui": "/ui",
        "doh_enabled": True,
        "proxy_configured": bool(get_proxy_url()),
        "tls_spoofing": HAS_CURL_CFFI,
        "graph_db": os.path.basename(GRAPH_DB_PATH),
        "docs": "/docs",
    }


@app.get("/ui", response_class=HTMLResponse)
@app.get("/app", response_class=HTMLResponse)
def serve_ui() -> HTMLResponse:
    ui_candidates = [
        os.path.join(os.path.dirname(_APP_DIR), "ui", "auth_ui.html"),
        os.path.join(_APP_DIR, "auth_ui.html"),
    ]
    ui_path = next((p for p in ui_candidates if os.path.exists(p)), None)
    if not ui_path:
        raise HTTPException(status_code=404, detail="auth_ui.html not found")
    with open(ui_path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


@app.get("/api/graph/stats", dependencies=[Depends(verify_api_key)])
def api_graph_stats() -> Dict[str, Any]:
    return get_graph_stats()


@app.get("/api/username/{handle}", dependencies=[Depends(verify_api_key)])
def api_username(handle: str, platforms: bool = True, scan_tier: str = "top") -> Dict[str, Any]:
    return lookup_username(handle, include_platforms=platforms, scan_tier=scan_tier)


@app.get("/api/instagram/{handle}", dependencies=[Depends(verify_api_key)])
def api_instagram(handle: str) -> Dict[str, Any]:
    return lookup_instagram(handle)


@app.get("/api/discord/{user_id}", dependencies=[Depends(verify_api_key)])
def api_discord(user_id: str) -> Dict[str, Any]:
    return lookup_discord(user_id)


@app.get("/api/phone/{number}", dependencies=[Depends(verify_api_key)])
def api_phone(number: str) -> Dict[str, Any]:
    return lookup_phone(number)


@app.get("/api/email/{email}", dependencies=[Depends(verify_api_key)])
def api_email(email: str) -> Dict[str, Any]:
    return lookup_email(email)


@app.get("/api/name/{name}", dependencies=[Depends(verify_api_key)])
def api_name(name: str, state: Optional[str] = None, city: Optional[str] = None) -> Dict[str, Any]:
    return lookup_name(name, state=state, city=city)


@app.get("/api/address/{address}", dependencies=[Depends(verify_api_key)])
def api_address(address: str) -> Dict[str, Any]:
    return lookup_address(address)


@app.get("/api/vin/{vin}", dependencies=[Depends(verify_api_key)])
def api_vin(vin: str) -> Dict[str, Any]:
    return lookup_vin(vin)


@app.get("/api/domain/{domain}", dependencies=[Depends(verify_api_key)])
def api_domain(domain: str) -> Dict[str, Any]:
    return lookup_domain(domain)


@app.get("/api/ip/{ip}", dependencies=[Depends(verify_api_key)])
def api_ip(ip: str) -> Dict[str, Any]:
    return lookup_ip(ip)


@app.get("/api/lookup", dependencies=[Depends(verify_api_key)])
def api_lookup_get(
    type: str = Query(..., description="Name, Username, Instagram, Discord ID, Phone, Email, Address, VIN, Domain, IP"),
    target: str = Query(..., description="Target value to search"),
    pivot: bool = True,
    scan_tier: str = "top",
    state: Optional[str] = None,
    city: Optional[str] = None,
) -> Dict[str, Any]:
    return run_recursive_lookup(type, target, pivot=pivot, scan_tier=scan_tier, state=state, city=city)


@app.post("/api/lookup", dependencies=[Depends(verify_api_key)])
def api_lookup_post(body: LookupRequest) -> Dict[str, Any]:
    if body.proxy is not None:
        set_proxy_url(body.proxy)
    return run_recursive_lookup(body.type, body.target, pivot=body.pivot, scan_tier=body.scan_tier, state=body.state, city=body.city)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("auth_api:app", host="0.0.0.0", port=8000, reload=False)
