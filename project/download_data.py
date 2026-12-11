#!/usr/bin/env python3
"""Download the raw sources of Kevlar: CISA KEV, FIRST EPSS and NVD (CVE API 2.0).

Run each source ONCE, from the repository root:

    python project/download_data.py kev
    python project/download_data.py epss
    python project/download_data.py nvd              # slow without API key (~35 min)
    python project/download_data.py nvd --max-pages 2  # quick test

Everything lands in project/data/raw/ (ignored by git) and project/data/raw/manifest.json
records date, URL, size, hash and version of each source.
NVD is resumable: if it is interrupted, run the same command again. Running it when
every page is already on disk only rebuilds the manifest entry (keeping the original
download date).

Standard library only, so it needs no extra packages.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

# ---------------------------------------------------------------- settings
ROOT = Path(__file__).resolve().parent          # project/
RAW = ROOT / "data" / "raw"
MANIFEST = RAW / "manifest.json"
USER_AGENT = "kevlar-uni-project/1.0 (student project; github.com/foxploit/kevlar)"

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
# First one is tried first; the second is the older host, kept as a fallback.
EPSS_URLS = [
    "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    "https://epss.cyentia.com/epss_scores-current.csv.gz",
]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE_SIZE = 2000      # maximum allowed by the API
NVD_PAUSE = 6.5           # seconds between requests: no key = 5 requests / 30 s
RETRIES = 6
TIMEOUT = 120             # seconds per request


# ---------------------------------------------------------------- helpers
def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str) -> bytes:
    """GET with retries and growing waits. 404 and other client errors fail at once."""
    for attempt in range(1, RETRIES + 1):
        req = Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urlopen(req, timeout=TIMEOUT) as resp:
                return resp.read()
        except HTTPError as err:
            retryable = err.code in (403, 429) or err.code >= 500
            if not retryable or attempt == RETRIES:
                raise
            reason = f"HTTP {err.code}"
        except (URLError, TimeoutError) as err:
            if attempt == RETRIES:
                raise
            reason = str(err)
        wait = 10 * attempt
        print(f"  {reason}; retry {attempt}/{RETRIES - 1} in {wait}s", file=sys.stderr)
        time.sleep(wait)
    raise RuntimeError("unreachable")


def write_atomic(path: Path, data: bytes) -> None:
    """Write to a temp file and rename, so an interrupted run never leaves a corrupt file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def read_manifest() -> dict:
    return json.loads(MANIFEST.read_text()) if MANIFEST.exists() else {}


def update_manifest(key: str, info: dict) -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    manifest = read_manifest()
    manifest[key] = info
    MANIFEST.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------- KEV
def download_kev() -> None:
    print(f"KEV: {KEV_URL}")
    data = fetch(KEV_URL)
    catalog = json.loads(data)  # fails here if the response is not JSON
    out = RAW / "kev" / "known_exploited_vulnerabilities.json"
    write_atomic(out, data)
    info = {
        "url": KEV_URL,
        "downloaded_at": now_utc(),
        "file": str(out.relative_to(ROOT)),
        "bytes": len(data),
        "sha256": sha256(data),
        "catalog_version": catalog.get("catalogVersion"),
        "date_released": catalog.get("dateReleased"),
        "count": catalog.get("count"),
        "rows_in_file": len(catalog.get("vulnerabilities", [])),
    }
    update_manifest("kev", info)
    print(f"  OK: {info['rows_in_file']} entries, catalog {info['catalog_version']}")


# ---------------------------------------------------------------- EPSS
def download_epss() -> None:
    last_error: Exception | None = None
    for url in EPSS_URLS:
        print(f"EPSS: {url}")
        try:
            data = fetch(url)
        except (HTTPError, URLError, TimeoutError) as err:
            print(f"  failed: {err}", file=sys.stderr)
            last_error = err
            continue
        # First line looks like: #model_version:vYYYY.MM.DD,score_date:YYYY-MM-DDTHH:MM:SSZ
        first_line = gzip.decompress(data).split(b"\n", 1)[0].decode().strip()
        out = RAW / "epss" / "epss_scores-current.csv.gz"
        write_atomic(out, data)
        info = {
            "url": url,
            "downloaded_at": now_utc(),
            "file": str(out.relative_to(ROOT)),
            "bytes": len(data),
            "sha256": sha256(data),
            "header_line": first_line,
        }
        for part in first_line.lstrip("#").split(","):
            key, _, value = part.partition(":")
            if key in ("model_version", "score_date"):
                info[key] = value
        update_manifest("epss", info)
        print(f"  OK: {first_line}")
        return
    raise SystemExit(f"EPSS: every URL failed (last error: {last_error})")


# ---------------------------------------------------------------- NVD
def nvd_page_path(start: int) -> Path:
    return RAW / "nvd" / f"page_{start:07d}.json.gz"


def nvd_fetch_page(start: int) -> dict:
    url = f"{NVD_URL}?resultsPerPage={NVD_PAGE_SIZE}&startIndex={start}"
    data = fetch(url)
    page = json.loads(data)
    if "vulnerabilities" not in page:
        raise RuntimeError(f"Unexpected NVD response at startIndex={start}")
    write_atomic(nvd_page_path(start), gzip.compress(data, compresslevel=6))
    return page


def download_nvd(max_pages: int | None) -> None:
    print(f"NVD: {NVD_URL} (no API key, {NVD_PAUSE}s between requests)")
    first = nvd_page_path(0)
    if first.exists():
        page0 = json.loads(gzip.decompress(first.read_bytes()))
    else:
        page0 = nvd_fetch_page(0)
        time.sleep(NVD_PAUSE)
    total = page0["totalResults"]
    starts = list(range(0, total, NVD_PAGE_SIZE))
    if max_pages:
        starts = starts[:max_pages]
    print(f"  totalResults={total}, pages to have: {len(starts)}")

    todo = [s for s in starts if not nvd_page_path(s).exists()]
    print(f"  already on disk: {len(starts) - len(todo)}, to download: {len(todo)}")
    t0 = time.time()
    for i, start in enumerate(todo, 1):
        nvd_fetch_page(start)
        elapsed = time.time() - t0
        eta = elapsed / i * (len(todo) - i)
        print(f"  page {i}/{len(todo)} (startIndex={start}) ETA {eta / 60:.1f} min")
        time.sleep(NVD_PAUSE)

    # Final check: how many CVEs are really stored vs what the API announced.
    stored = 0
    size = 0
    for start in starts:
        path = nvd_page_path(start)
        size += path.stat().st_size
        stored += len(json.loads(gzip.decompress(path.read_bytes()))["vulnerabilities"])

    # Nothing downloaded now: keep the real download date of the earlier run.
    previous = read_manifest().get("nvd", {})
    keep_date = not todo and previous.get("downloaded_at")
    info = {
        "url": NVD_URL,
        "downloaded_at": keep_date or now_utc(),
        "api_timestamp_first_page": page0.get("timestamp"),
        "format": page0.get("format"),
        "version": page0.get("version"),
        "total_results_announced": total,
        "cves_stored": stored,
        "extra_vs_announced": stored - total,
        "pages": len(starts),
        "page_size": NVD_PAGE_SIZE,
        "bytes_on_disk": size,
        # NVD publishes CVEs while we paginate, so the last page can hold more than announced.
        "complete": stored >= total,
        "api_key_used": False,
    }
    update_manifest("nvd", info)
    print(f"  OK: {stored}/{total} CVEs ({stored - total:+d}), {size / 1e6:.0f} MB gzipped, complete={info['complete']}")
    if stored < total and not max_pages:
        print("  Note: fewer CVEs than announced; rerun this command to refill missing pages.", file=sys.stderr)


# ---------------------------------------------------------------- main
def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("source", choices=["kev", "epss", "nvd"])
    parser.add_argument("--max-pages", type=int, default=None, help="NVD only: stop after N pages (testing)")
    args = parser.parse_args()
    if args.source == "kev":
        download_kev()
    elif args.source == "epss":
        download_epss()
    else:
        download_nvd(args.max_pages)


if __name__ == "__main__":
    main()
