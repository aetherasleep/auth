"""
scraper.py — 3-Tier Passive OSINT Fetch & Public-Record Scraping Pipeline
=========================================================================
Provides:
  - Tier 1: Async REST/JSON APIs via `httpx.AsyncClient`
  - Tier 2: TLS-fingerprinted fetches via `curl_cffi` (`impersonate="chrome"`)
  - Tier 3: Headless `playwright.async_api` with stealth, resource blocking
            (images/fonts/media/stylesheets), and `page.on("response")` XHR/JSON
            interception
  - Per-domain rate limiting and SQLite `scrape_cache` with `fetched_at` TTLs
    inside `osint_graph.db`.
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional

import httpx

try:
    from curl_cffi import requests as cffi_requests

    HAS_CURL_CFFI = True
except ImportError:
    cffi_requests = None
    HAS_CURL_CFFI = False

try:
    from playwright.async_api import async_playwright

    HAS_PLAYWRIGHT = True
except ImportError:
    async_playwright = None
    HAS_PLAYWRIGHT = False

try:
    from playwright_stealth import stealth_async

    HAS_STEALTH = True
except ImportError:
    stealth_async = None
    HAS_STEALTH = False


_APP_DIR = os.path.dirname(os.path.abspath(__file__))
GRAPH_DB_PATH = os.path.join(_APP_DIR, "osint_graph.db")

_CACHE_LOCK = threading.Lock()
_RATE_LOCK = threading.Lock()
_DOMAIN_LAST_HIT: Dict[str, float] = {}

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": "",
    "DNT": "1",
}

WAF_MARKERS = (
    "captcha",
    "verify you are human",
    "cf-browser-verification",
    "just a moment...",
    "access denied",
    "attention required! | cloudflare",
    "perimeterx",
)


def _init_scrape_cache() -> None:
    with _CACHE_LOCK:
        conn = sqlite3.connect(GRAPH_DB_PATH)
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scrape_cache (
                    cache_key TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    body TEXT NOT NULL,
                    intercepted_json TEXT NOT NULL,
                    fetched_at REAL NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()


_init_scrape_cache()


def get_cached_scrape(cache_key: str, ttl_seconds: int = 3600) -> Optional[Dict[str, Any]]:
    now = time.time()
    with _CACHE_LOCK:
        conn = sqlite3.connect(GRAPH_DB_PATH)
        try:
            row = conn.execute(
                "SELECT url, tier, status_code, body, intercepted_json, fetched_at FROM scrape_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            url, tier, status_code, body, inter_json, fetched_at = row
            if (now - float(fetched_at)) > ttl_seconds:
                return None
            return {
                "url": url,
                "tier": tier,
                "status_code": status_code,
                "body": body,
                "intercepted_json": json.loads(inter_json or "[]"),
                "fetched_at": fetched_at,
                "cached": True,
            }
        finally:
            conn.close()


def set_cached_scrape(
    cache_key: str,
    url: str,
    tier: str,
    status_code: int,
    body: str,
    intercepted_json: Optional[List[Any]] = None,
) -> None:
    now = time.time()
    with _CACHE_LOCK:
        conn = sqlite3.connect(GRAPH_DB_PATH)
        try:
            conn.execute(
                """
                INSERT INTO scrape_cache (cache_key, url, tier, status_code, body, intercepted_json, fetched_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    status_code = excluded.status_code,
                    body = excluded.body,
                    intercepted_json = excluded.intercepted_json,
                    fetched_at = excluded.fetched_at
                """,
                (cache_key, url, tier, status_code, body[:200000], json.dumps(intercepted_json or []), now),
            )
            conn.commit()
        finally:
            conn.close()


def _rate_limit_domain(url: str, min_interval: float = 0.75) -> None:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if not host:
        return
    with _RATE_LOCK:
        last = _DOMAIN_LAST_HIT.get(host, 0.0)
        wait = min_interval - (time.monotonic() - last)
        if wait > 0:
            time.sleep(min(wait, 2.0))
        _DOMAIN_LAST_HIT[host] = time.monotonic()


def _has_waf_or_captcha(status_code: int, body: str) -> bool:
    if status_code in (403, 429, 503):
        return True
    low = (body or "")[:12000].lower()
    return any(m in low for m in WAF_MARKERS)


class TieredScraper:
    """3-Tier fetch pipeline with SQLite TTL caching and per-domain rate limiting."""

    @staticmethod
    async def fetch_tier1_async(
        url: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        proxy_url: Optional[str] = None,
        timeout: float = 7.0,
        ttl: int = 3600,
    ) -> Dict[str, Any]:
        """Tier 1: Direct async REST/JSON API call via httpx."""
        ckey = f"t1:{proxy_url or ''}:{url}:{json.dumps(params or {}, sort_keys=True)}"
        cached = get_cached_scrape(ckey, ttl_seconds=ttl)
        if cached:
            return cached

        _rate_limit_domain(url, 0.4)
        merged = dict(DEFAULT_HEADERS)
        if headers:
            merged.update(headers)
        merged["Referer"] = ""
        merged["DNT"] = "1"

        client_kwargs: Dict[str, Any] = {"timeout": timeout, "follow_redirects": True}
        if proxy_url:
            client_kwargs["proxy"] = proxy_url

        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.get(url, headers=merged, params=params)
            res = {
                "url": str(resp.url),
                "tier": "tier1_httpx",
                "status_code": resp.status_code,
                "body": resp.text,
                "intercepted_json": [],
                "cached": False,
            }
            if resp.status_code == 200:
                set_cached_scrape(ckey, str(resp.url), "tier1_httpx", resp.status_code, resp.text)
            return res

    @staticmethod
    def fetch_tier2_cffi(
        url: str,
        headers: Optional[Dict[str, str]] = None,
        proxy_url: Optional[str] = None,
        timeout: float = 7.0,
        ttl: int = 3600,
    ) -> Dict[str, Any]:
        """Tier 2: TLS-fingerprinted GET via curl_cffi (impersonate='chrome')."""
        ckey = f"t2:{proxy_url or ''}:{url}"
        cached = get_cached_scrape(ckey, ttl_seconds=ttl)
        if cached:
            return cached

        _rate_limit_domain(url, 0.75)
        merged = dict(DEFAULT_HEADERS)
        if headers:
            merged.update(headers)
        merged["Referer"] = ""
        merged["DNT"] = "1"
        proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None

        if HAS_CURL_CFFI:
            resp = cffi_requests.get(url, headers=merged, timeout=timeout, allow_redirects=True, proxies=proxies, impersonate="chrome")
        else:
            resp = httpx.get(url, headers=merged, timeout=timeout, follow_redirects=True, proxy=proxy_url or None)

        blocked = _has_waf_or_captcha(resp.status_code, resp.text)
        res = {
            "url": str(resp.url),
            "tier": "tier2_cffi",
            "status_code": resp.status_code,
            "body": resp.text,
            "blocked_by_waf": blocked,
            "intercepted_json": [],
            "cached": False,
        }
        if resp.status_code == 200 and not blocked:
            set_cached_scrape(ckey, str(resp.url), "tier2_cffi", resp.status_code, resp.text)
        return res

    @staticmethod
    async def fetch_tier3_playwright(
        url: str,
        form_input_selector: Optional[str] = None,
        form_value: Optional[str] = None,
        submit_selector: Optional[str] = None,
        intercept_url_substr: Optional[str] = None,
        proxy_url: Optional[str] = None,
        timeout_ms: int = 12000,
        ttl: int = 3600,
    ) -> Dict[str, Any]:
        """Tier 3: Headless Playwright with stealth, resource blocking, and XHR/JSON interception."""
        ckey = f"t3:{proxy_url or ''}:{url}:{form_value or ''}"
        cached = get_cached_scrape(ckey, ttl_seconds=ttl)
        if cached:
            return cached

        if not HAS_PLAYWRIGHT:
            return {"url": url, "tier": "tier3_playwright", "status_code": 0, "body": "", "blocked_by_waf": False, "error": "playwright not installed", "intercepted_json": []}

        _rate_limit_domain(url, 1.2)
        intercepted: List[Dict[str, Any]] = []

        launch_kwargs: Dict[str, Any] = {"headless": True}
        if proxy_url:
            launch_kwargs["proxy"] = {"server": proxy_url}

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(**launch_kwargs)
            try:
                context = await browser.new_context(
                    user_agent=DEFAULT_HEADERS["User-Agent"],
                    viewport={"width": 1280, "height": 800},
                )
                page = await context.new_page()
                if HAS_STEALTH and stealth_async:
                    await stealth_async(page)
                else:
                    await page.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined})")

                # Block heavy static assets to keep headless scraping fast
                async def _block_assets(route):
                    if route.request.resource_type in ("image", "font", "media", "stylesheet"):
                        await route.abort()
                    else:
                        await route.continue_()

                await page.route("**/*", _block_assets)

                # Intercept XHR / JSON API payloads
                async def _on_response(response):
                    try:
                        ct = (response.headers.get("content-type") or "").lower()
                        if "json" in ct and (not intercept_url_substr or intercept_url_substr in response.url.lower()):
                            payload = await response.json()
                            intercepted.append({"url": response.url, "status": response.status, "data": payload})
                    except Exception:
                        pass

                page.on("response", _on_response)

                resp = await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                status_code = resp.status if resp else 0

                if form_input_selector and form_value:
                    try:
                        await page.fill(form_input_selector, form_value, timeout=4000)
                        if submit_selector:
                            await page.click(submit_selector, timeout=4000)
                        else:
                            await page.press(form_input_selector, "Enter")
                        await page.wait_for_timeout(1800)
                    except Exception:
                        pass

                body = await page.content()
                blocked = _has_waf_or_captcha(status_code, body)
                if status_code == 200 and not blocked:
                    set_cached_scrape(ckey, page.url, "tier3_playwright", status_code, body, intercepted)

                return {
                    "url": page.url,
                    "tier": "tier3_playwright",
                    "status_code": status_code,
                    "body": body,
                    "blocked_by_waf": blocked,
                    "intercepted_json": intercepted,
                    "cached": False,
                }
            finally:
                await browser.close()


def run_async(coro) -> Any:
    """Safely run an async coroutine from sync FastAPI/threadpool context."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if loop and loop.is_running():
        result_box: Dict[str, Any] = {}
        err_box: Dict[str, BaseException] = {}

        def _runner():
            try:
                result_box["val"] = asyncio.run(coro)
            except BaseException as exc:
                err_box["err"] = exc

        t = threading.Thread(target=_runner, daemon=True)
        t.start()
        t.join(timeout=20)
        if "err" in err_box:
            raise err_box["err"]
        return result_box.get("val")
    return asyncio.run(coro)


def query_arcgis_property(query_text: str, arcgis_url: Optional[str] = None, proxy_url: Optional[str] = None) -> Dict[str, Any]:
    """
    Query an ArcGIS REST FeatureServer/MapServer endpoint first (Tier 1 JSON),
    falling back to Playwright if a custom portal URL is provided without REST JSON.
    """
    if not arcgis_url:
        return {"status": "skipped", "reason": "No county ArcGIS endpoint configured", "records": []}
    is_arcgis_rest = any(tok in arcgis_url.lower() for tok in ("featureserver", "mapserver", "/query"))
    if not is_arcgis_rest and HAS_PLAYWRIGHT:
        try:
            q_url = f"{arcgis_url}{'&' if '?' in arcgis_url else '?'}q={urllib.parse.quote(query_text)}"
            t3 = run_async(TieredScraper.fetch_tier3_playwright(q_url, proxy_url=proxy_url))
            if t3["status_code"] == 200 and not t3.get("blocked_by_waf"):
                return {
                    "status": "ok",
                    "tier": "tier3_playwright",
                    "url": t3["url"],
                    "intercepted_json": t3.get("intercepted_json", [])[:5],
                    "records": [],
                }
            return {"status": "blocked_by_waf", "tier": "tier3_playwright", "url": q_url, "records": []}
        except Exception as exc:
            return {"status": "error", "error": str(exc), "records": []}
    try:
        params = {
            "where": f"UPPER(OWNER) LIKE '%{query_text.upper().replace(chr(39), '')}%' OR UPPER(ADDRESS) LIKE '%{query_text.upper().replace(chr(39), '')}%'",
            "outFields": "*",
            "f": "json",
            "resultRecordCount": 5,
        }
        res = run_async(TieredScraper.fetch_tier1_async(arcgis_url, params=params, proxy_url=proxy_url))
        if res["status_code"] == 200:
            data = json.loads(res["body"])
            features = [f.get("attributes", {}) for f in data.get("features", [])]
            return {"status": "ok", "tier": "tier1_arcgis_rest", "records": features}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "records": []}
    return {"status": "no_match", "records": []}


def scrape_portal_graceful(
    portal_name: str,
    url: str,
    proxy_url: Optional[str] = None,
    use_playwright: bool = True,
) -> Dict[str, Any]:
    """
    Attempt Tier 2 (curl_cffi) then optional Tier 3 (Playwright) on a public portal.
    Gracefully reports WAF/CAPTCHA blocks without attempting bypasses.
    """
    try:
        t2 = TieredScraper.fetch_tier2_cffi(url, proxy_url=proxy_url)
        if t2["status_code"] == 200 and not t2.get("blocked_by_waf"):
            return {
                "portal": portal_name,
                "status": "scraped_record",
                "tier": "tier2_cffi",
                "url": t2["url"],
                "snippet_len": len(t2["body"]),
            }
        if t2.get("blocked_by_waf") and not use_playwright:
            return {"portal": portal_name, "status": "blocked_by_waf", "url": url}
    except Exception:
        pass

    if use_playwright and HAS_PLAYWRIGHT:
        try:
            t3 = run_async(TieredScraper.fetch_tier3_playwright(url, proxy_url=proxy_url))
            if t3["status_code"] == 200 and not t3.get("blocked_by_waf"):
                return {
                    "portal": portal_name,
                    "status": "scraped_record",
                    "tier": "tier3_playwright",
                    "url": t3["url"],
                    "intercepted_json_count": len(t3.get("intercepted_json", [])),
                }
            return {"portal": portal_name, "status": "blocked_by_waf", "url": url}
        except Exception as exc:
            return {"portal": portal_name, "status": "error", "error": str(exc), "url": url}

    return {"portal": portal_name, "status": "blocked_by_waf", "url": url}
