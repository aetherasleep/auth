# auth

Passive OSINT desktop application and REST API with DoH leak prevention, 3-tier fetch pipeline (`httpx` / `curl_cffi` / `playwright`), recursive pivoting, and a persistent SQLite entity graph.

## Project Structure

```text
auth/
├── auth.py              # Native desktop app launcher (pywebview)
├── requirements.txt     # Python dependencies
├── ui/
│   └── auth_ui.html     # Matte-transparent webview UI
└── api/
    ├── __init__.py
    ├── auth_api.py      # FastAPI backend & OSINT modules
    ├── scraper.py       # 3-tier fetch & Playwright XHR interceptor
    └── seed_graph.py    # Bulk seeder (Bluesky, GHArchive, FAA, FCC)
```

## Setup

```powershell
pip install -r requirements.txt
playwright install chromium
```

## Run

- **Desktop App:**
  ```powershell
  python auth.py
  ```
- **Standalone API Server:**
  ```powershell
  cd api
  uvicorn auth_api:app --host 127.0.0.1 --port 8000
  ```

## Optional Environment Variables

- `PROXY_URL` — Global proxy (e.g. `socks5h://127.0.0.1:9050`)
- `AUTH_API_KEY` — Optional API key header (`X-API-Key`)
- `SEC_EDGAR_USER_AGENT` — Compliant SEC EDGAR User-Agent
- `COURTLISTENER_API_TOKEN` — Optional CourtListener RECAP API token
- `ARCGIS_PROPERTY_URL` — County ArcGIS REST endpoint or property portal URL
- `URLSCAN_API_KEY` / `ABUSEIPDB_API_KEY` — Optional API keys
- `ENABLE_HEADLESS_SCRAPE` — `true` (default) or `false`
