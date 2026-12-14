"""
seed_graph.py — Zero-Cost Background Bulk-Seeding Worker for osint_graph.db
=============================================================================
Imports normalization and SQLite graph helpers from `auth_api.py` so all
bulk-seeded records share identical canonicalization, deduplication, and
schema rules with `ingestion_type='bulk_seed'`.

Usage:
  python seed_graph.py --source bluesky --limit 500
  python seed_graph.py --source gharchive --limit 1000 --date 2026-12-08 --hour 18
  python seed_graph.py --source faa --file PILOT_BASIC.csv --limit 5000
  python seed_graph.py --source fcc --file EN.dat --limit 5000
  python seed_graph.py --source all --limit 500 --proxy socks5h://127.0.0.1:9050
"""

from __future__ import annotations

import argparse
import csv
import datetime
import gzip
import json
import os
import sys
import urllib.parse
from typing import List, Optional, Tuple

import requests
import websocket

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

import auth_api  # noqa: E402


def _flush_batch(batch: List[Tuple[str, str, str, str, str, str, str]], confidence_tier: str = "confirmed_api") -> int:
    if not batch:
        return 0
    count = auth_api.record_graph_edges(batch, ingestion_type="bulk_seed", source_mode="bulk_seed", confidence_tier=confidence_tier)
    batch.clear()
    return count


# ---------------------------------------------------------------------------
# 1. BLUESKY JETSTREAM REAL-TIME PROFILE SEEDER
# ---------------------------------------------------------------------------
def seed_bluesky_jetstream(limit: int = 500, batch_size: int = 100) -> int:
    """Subscribe to Bluesky Jetstream profile commits and batch-insert custom domains & bio URLs."""
    ws_url = "wss://jetstream2.us-east.bsky.network/subscribe?wantedCollections=app.bsky.actor.profile"
    ws_kwargs: dict = {"timeout": 15}

    proxy_url = auth_api.get_proxy_url()
    if proxy_url:
        parsed = urllib.parse.urlparse(proxy_url)
        if parsed.hostname and parsed.port:
            ws_kwargs["http_proxy_host"] = parsed.hostname
            ws_kwargs["http_proxy_port"] = parsed.port
            if parsed.scheme.startswith("socks5"):
                ws_kwargs["proxy_type"] = "socks5h" if "h" in parsed.scheme else "socks5"

    ws = websocket.create_connection(ws_url, **ws_kwargs)
    batch: List[Tuple[str, str, str, str, str, str, str]] = []
    total_edges = 0
    processed = 0

    try:
        while processed < limit:
            raw = ws.recv()
            if not raw:
                break
            try:
                ev = json.loads(raw)
            except Exception:
                continue
            if ev.get("kind") != "commit":
                continue
            commit = ev.get("commit") or {}
            record = commit.get("record") or {}
            if record.get("$type") != "app.bsky.actor.profile":
                continue

            processed += 1
            did = (ev.get("did") or "").strip().lower()
            handle = (ev.get("handle") or record.get("handle") or did).strip().lstrip("@").lower()
            desc = record.get("description") or ""

            if handle and not handle.startswith("did:") and not handle.endswith(".bsky.social"):
                dom = auth_api._extract_root_domain(handle)
                if dom:
                    batch.append(("username", auth_api.canonicalize_target("username", handle), "domain", dom, "bluesky_custom_handle", "bluesky_jetstream", "high"))

            for u in auth_api.URL_RE.findall(desc):
                dom = auth_api._extract_root_domain(u)
                if dom and handle:
                    src_type = "username" if not handle.startswith("did:") else "bluesky_did"
                    batch.append((src_type, handle, "domain", dom, "bluesky_bio_url", "bluesky_jetstream", "medium"))

            if len(batch) >= batch_size:
                total_edges += _flush_batch(batch)
    finally:
        total_edges += _flush_batch(batch)
        ws.close()

    return total_edges


# ---------------------------------------------------------------------------
# 2. GITHUB ARCHIVE HOURLY EVENT SEEDER
# ---------------------------------------------------------------------------
def parse_gharchive_stream(lines_iter, limit: int = 500, batch_size: int = 100) -> int:
    """Stream-parse GitHub Archive JSON lines for PushEvent actor/email/name edges."""
    batch: List[Tuple[str, str, str, str, str, str, str]] = []
    total_edges = 0
    processed = 0

    for raw_line in lines_iter:
        if processed >= limit:
            break
        try:
            line = raw_line.decode("utf-8", errors="ignore") if isinstance(raw_line, bytes) else raw_line
            ev = json.loads(line)
        except Exception:
            continue
        if ev.get("type") != "PushEvent":
            continue

        actor_login = auth_api.canonicalize_target("username", (ev.get("actor") or {}).get("login") or "")
        commits = (ev.get("payload") or {}).get("commits") or []
        if not actor_login or not commits:
            continue

        processed += 1
        for c in commits:
            author = c.get("author") or {}
            raw_email = (author.get("email") or "").strip().lower()
            author_name = (author.get("name") or "").strip()
            if not raw_email or "users.noreply.github.com" in raw_email or "@" not in raw_email:
                continue
            canon_email = auth_api.canonicalize_target("email", raw_email)
            batch.append(("username", actor_login, "email", canon_email, "github_commit", "gharchive", "high"))
            if author_name and len(author_name) >= 2:
                batch.append(("email", canon_email, "name", author_name.lower(), "commit_author_name", "gharchive", "medium"))

        if len(batch) >= batch_size:
            total_edges += _flush_batch(batch)

    total_edges += _flush_batch(batch)
    return total_edges


def seed_gharchive(limit: int = 500, date_str: Optional[str] = None, hour: Optional[int] = None, batch_size: int = 100) -> int:
    """Download compressed hourly GitHub Archive JSON dump and stream-decompress PushEvents."""
    target_dt = datetime.datetime.now(tz=datetime.timezone.utc) - datetime.timedelta(hours=2)
    d_str = date_str or target_dt.strftime("%Y-%m-%d")
    h_int = hour if hour is not None else target_dt.hour
    url = f"https://data.gharchive.org/{d_str}-{h_int}.json.gz"

    resp = requests.get(
        url,
        headers=auth_api.HTTP_HEADERS,
        proxies=auth_api._get_proxies_dict(),
        stream=True,
        timeout=20,
    )
    resp.raise_for_status()
    with gzip.GzipFile(fileobj=resp.raw) as gz:
        return parse_gharchive_stream(gz, limit=limit, batch_size=batch_size)


# ---------------------------------------------------------------------------
# 3. FAA AIRMEN & FCC ULS BULK CSV IMPORTERS
# ---------------------------------------------------------------------------
def seed_faa_airmen_csv(file_path: str, limit: int = 5000, batch_size: int = 200) -> int:
    """Ingest FAA Airmen Registry CSV (names, certificate/unique ID, city/state/address)."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"FAA CSV not found: {file_path}")
    batch: List[Tuple[str, str, str, str, str, str, str]] = []
    total_edges = 0
    processed = 0

    with open(file_path, "r", encoding="utf-8", errors="ignore", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if processed >= limit:
                break
            norm_row = {str(k).strip().upper(): (v or "").strip() for k, v in row.items() if k}
            first = norm_row.get("FIRST NAME") or norm_row.get("FIRST_NAME") or ""
            last = norm_row.get("LAST NAME") or norm_row.get("LAST_NAME") or ""
            full_name = f"{first} {last}".strip() or norm_row.get("NAME") or ""
            if len(full_name) < 3:
                continue
            city = norm_row.get("CITY") or ""
            state = norm_row.get("STATE") or ""
            street = norm_row.get("STREET 1") or norm_row.get("STREET1") or norm_row.get("ADDRESS") or ""
            cert_id = norm_row.get("UNIQUE ID") or norm_row.get("CERT_ID") or norm_row.get("CERTIFICATE") or ""

            loc = ", ".join(p for p in (street, city, state) if p)
            if loc:
                batch.append(("name", full_name.lower(), "address", loc.lower(), "faa_mailing_address", "faa_airmen", "high"))
            if cert_id:
                batch.append(("name", full_name.lower(), "faa_cert", cert_id.lower(), "faa_certificate", "faa_airmen", "high"))
            processed += 1
            if len(batch) >= batch_size:
                total_edges += _flush_batch(batch, confidence_tier="confirmed_api")

    total_edges += _flush_batch(batch, confidence_tier="confirmed_api")
    return total_edges


def seed_fcc_uls_csv(file_path: str, limit: int = 5000, batch_size: int = 200) -> int:
    """Ingest FCC ULS Registry CSV/DAT (entity name, callsign, street/city/state)."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"FCC file not found: {file_path}")
    batch: List[Tuple[str, str, str, str, str, str, str]] = []
    total_edges = 0
    processed = 0

    with open(file_path, "r", encoding="utf-8", errors="ignore", newline="") as f:
        sample = f.read(2048)
        f.seek(0)
        delim = "|" if "|" in sample and "," not in sample.splitlines()[0] else ","
        reader = csv.DictReader(f, delimiter=delim)
        for row in reader:
            if processed >= limit:
                break
            norm_row = {str(k).strip().upper(): (v or "").strip() for k, v in row.items() if k}
            entity_name = norm_row.get("ENTITY_NAME") or norm_row.get("NAME") or f"{norm_row.get('FIRST_NAME', '')} {norm_row.get('LAST_NAME', '')}".strip()
            callsign = norm_row.get("CALL_SIGN") or norm_row.get("CALLSIGN") or ""
            street = norm_row.get("STREET_ADDRESS") or norm_row.get("ADDRESS") or ""
            city = norm_row.get("CITY") or ""
            state = norm_row.get("STATE") or ""
            if len(entity_name) < 3:
                continue

            if callsign:
                batch.append(("name", entity_name.lower(), "fcc_callsign", callsign.lower(), "fcc_license", "fcc_uls", "high"))
            loc = ", ".join(p for p in (street, city, state) if p)
            if loc:
                batch.append(("name", entity_name.lower(), "address", loc.lower(), "fcc_mailing_address", "fcc_uls", "high"))
            processed += 1
            if len(batch) >= batch_size:
                total_edges += _flush_batch(batch, confidence_tier="confirmed_api")

    total_edges += _flush_batch(batch, confidence_tier="confirmed_api")
    return total_edges


# ---------------------------------------------------------------------------
# CLI ENTRYPOINT
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-cost live online & federal registry bulk seeder for osint_graph.db")
    parser.add_argument("--source", required=True, choices=["bluesky", "gharchive", "faa", "fcc", "all"], help="Data source to seed")
    parser.add_argument("--limit", type=int, default=500, help="Max records/events per source")
    parser.add_argument("--proxy", type=str, default="", help="Optional proxy URL (e.g., socks5h://127.0.0.1:9050)")
    parser.add_argument("--date", type=str, default=None, help="UTC date YYYY-MM-DD for gharchive")
    parser.add_argument("--hour", type=int, default=None, help="UTC hour 0-23 for gharchive")
    parser.add_argument("--file", type=str, default=None, help="Local CSV/DAT path for --source faa or --source fcc")
    args = parser.parse_args()

    if args.proxy:
        auth_api.set_proxy_url(args.proxy)

    if args.source in ("bluesky", "all"):
        print(f"[*] Seeding Bluesky Jetstream (limit={args.limit})...")
        cnt = seed_bluesky_jetstream(limit=args.limit)
        print(f"[+] Bluesky seeded {cnt} edge(s).")

    if args.source in ("gharchive", "all"):
        print(f"[*] Seeding GitHub Archive (limit={args.limit})...")
        cnt = seed_gharchive(limit=args.limit, date_str=args.date, hour=args.hour)
        print(f"[+] GHArchive seeded {cnt} edge(s).")

    if args.source == "faa":
        if not args.file:
            print("[!] --file <path> is required for --source faa")
            sys.exit(1)
        cnt = seed_faa_airmen_csv(args.file, limit=args.limit)
        print(f"[+] FAA Airmen seeded {cnt} edge(s).")

    if args.source == "fcc":
        if not args.file:
            print("[!] --file <path> is required for --source fcc")
            sys.exit(1)
        cnt = seed_fcc_uls_csv(args.file, limit=args.limit)
        print(f"[+] FCC ULS seeded {cnt} edge(s).")

    print("[*] Graph stats:", auth_api.get_graph_stats())


if __name__ == "__main__":
    main()
