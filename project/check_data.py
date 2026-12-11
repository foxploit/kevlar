#!/usr/bin/env python3
"""Check that the raw Kevlar data is complete and consistent.

    python project/check_data.py

Reads project/data/raw/ and reports what is wrong or missing, then prints a summary.
Writes nothing. Exit code 1 if any check FAILs.

Uses the pwntools logger when it is installed (pip install pwntools) and falls back
to plain prints otherwise, so it also runs in the course environment.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

try:  # optional dependency
    from pwn import log as _log
except ImportError:  # pragma: no cover
    _log = None

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw"
MANIFEST = RAW / "manifest.json"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

PROBLEMS: list[tuple[str, str]] = []


# ---------------------------------------------------------------- logging
def _emit(level: str, msg: str) -> None:
    if _log is not None:
        getattr(_log, level)("%s", msg)
    else:
        tag = {"success": "[+]", "warning": "[!]", "failure": "[-]", "info": "[*]"}[level]
        print(f"{tag} {msg}")


def info(msg: str) -> None:
    _emit("info", msg)


def ok(msg: str) -> None:
    _emit("success", msg)


def warn(msg: str) -> None:
    _emit("warning", msg)
    PROBLEMS.append(("WARN", msg))


def fail(msg: str) -> None:
    _emit("failure", msg)
    PROBLEMS.append(("FAIL", msg))


def check(condition: bool, good: str, bad: str, level=fail) -> bool:
    """Log `good` as a pass or `bad` as a warn/fail, and return the condition."""
    if condition:
        ok(good)
    else:
        level(bad)
    return condition


class Progress:
    """Progress line: pwntools spinner when available, one summary line otherwise."""

    def __init__(self, name: str) -> None:
        self._p = _log.progress(name) if _log is not None else None
        self._name = name

    def status(self, text: str) -> None:
        if self._p is not None:
            self._p.status("%s", text)

    def done(self, text: str) -> None:
        if self._p is not None:
            self._p.success("%s", text)
        else:
            print(f"[*] {self._name}: {text}")


def section(name: str) -> None:
    print()
    info(f"--- {name} ---")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- manifest
def check_manifest() -> dict:
    section("manifest")
    if not MANIFEST.exists():
        fail("project/data/raw/manifest.json does not exist: nothing has been downloaded")
        return {}
    try:
        manifest = json.loads(MANIFEST.read_text())
    except json.JSONDecodeError as err:
        fail(f"manifest.json is not valid JSON: {err}")
        return {}
    for key in ("kev", "epss", "nvd"):
        check(
            key in manifest,
            f"'{key}' recorded (downloaded_at {manifest.get(key, {}).get('downloaded_at')})",
            f"'{key}' missing from the manifest: run `python project/download_data.py {key}`",
        )
    return manifest


# ---------------------------------------------------------------- KEV
def check_kev(manifest: dict) -> set[str]:
    section("kev")
    meta = manifest.get("kev")
    if not meta:
        return set()
    path = ROOT / meta["file"]
    if not check(path.exists(), f"{meta['file']} found", f"{meta['file']} not found"):
        return set()
    check(sha256_file(path) == meta["sha256"], "sha256 matches the manifest", "sha256 differs from the manifest")
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as err:
        fail(f"not valid JSON: {err}")
        return set()
    vulns = data.get("vulnerabilities", [])
    check(
        data.get("count") == len(vulns),
        f"{len(vulns)} entries, count field agrees (catalog {data.get('catalogVersion')})",
        f"count field says {data.get('count')} but the file has {len(vulns)} entries",
    )
    ids = [v.get("cveID") for v in vulns]
    bad = [i for i in ids if not i or not CVE_RE.match(i)]
    dups = len(ids) - len(set(ids))
    check(dups == 0, "no duplicated cveID", f"duplicated cveID: {dups}")
    check(not bad, "all cveID well formed", f"malformed cveID: {len(bad)} (e.g. {bad[:3]})")

    dates = pd.to_datetime(pd.Series([v.get("dateAdded") for v in vulns]), errors="coerce", utc=True)
    nulls = int(dates.isna().sum())
    check(nulls == 0, "all dateAdded parse", f"unparseable dateAdded: {nulls}")
    if nulls < len(dates):
        ok(f"dateAdded range {dates.min().date()} -> {dates.max().date()}")
        future = int((dates > pd.Timestamp.now(tz="UTC")).sum())
        check(future == 0, "no dateAdded in the future", f"{future} entries with dateAdded in the future")
    return set(i for i in ids if i)


# ---------------------------------------------------------------- EPSS
def check_epss(manifest: dict) -> set[str]:
    section("epss")
    meta = manifest.get("epss")
    if not meta:
        return set()
    path = ROOT / meta["file"]
    if not check(path.exists(), f"{meta['file']} found", f"{meta['file']} not found"):
        return set()
    check(sha256_file(path) == meta["sha256"], "sha256 matches the manifest", "sha256 differs from the manifest")
    try:
        with gzip.open(path, "rt") as fh:
            header = fh.readline().strip()
        df = pd.read_csv(path, comment="#")
    except (OSError, EOFError, pd.errors.ParserError) as err:
        fail(f"cannot read the file: {err}")
        return set()
    check(
        header.startswith("#model_version"),
        f"header: {header}",
        f"unexpected first line, model version not found: {header!r}",
        level=warn,
    )
    if not check(
        {"cve", "epss", "percentile"} <= set(df.columns),
        f"columns {list(df.columns)}, {len(df)} rows",
        f"unexpected columns: {list(df.columns)}",
    ):
        return set()
    nulls = int(df.isna().sum().sum())
    check(nulls == 0, "no null cells", f"null cells: {nulls}")
    out = int(((df["epss"] < 0) | (df["epss"] > 1) | (df["percentile"] < 0) | (df["percentile"] > 1)).sum())
    check(out == 0, "all scores within [0, 1]", f"scores outside [0, 1]: {out}")
    dups = int(df["cve"].duplicated().sum())
    check(dups == 0, "no duplicated cve", f"duplicated cve: {dups}")
    check(len(df) >= 200_000, f"{len(df)} rows", f"only {len(df)} rows, expected several hundred thousand", level=warn)
    return set(df["cve"])


# ---------------------------------------------------------------- NVD
def check_nvd(manifest: dict) -> dict[str, str | None]:
    section("nvd")
    meta = manifest.get("nvd")
    if not meta:
        return {}
    page_size = meta.get("page_size", 2000)
    total = meta.get("total_results_announced", 0)
    expected = list(range(0, total, page_size))
    nvd_dir = RAW / "nvd"
    files = {int(p.name.split(".")[0].split("_")[1]): p for p in nvd_dir.glob("page_*.json.gz")}

    leftovers = list(nvd_dir.glob("*.tmp"))
    check(not leftovers, "no leftover .tmp files", f"leftover .tmp files: {len(leftovers)} (interrupted write)", level=warn)

    missing = [s for s in expected if s not in files]
    extra = [s for s in files if s not in expected]
    check(
        not missing,
        f"all {len(expected)} pages present",
        f"{len(missing)} pages missing (first startIndex: {missing[:5]}): rerun `download_data.py nvd`",
    )
    check(not extra, "no unexpected pages", f"{len(extra)} pages the manifest does not expect", level=warn)

    published: dict[str, str | None] = {}
    stored = 0
    broken: list[tuple[int, str]] = []
    short_pages: list[tuple[int, int]] = []
    progress = Progress("Reading NVD pages")
    starts = sorted(files)
    for n, start in enumerate(starts, 1):
        progress.status(f"{n}/{len(starts)}")
        try:
            page = json.loads(gzip.decompress(files[start].read_bytes()))
            vulns = page["vulnerabilities"]
        except (OSError, EOFError, json.JSONDecodeError, KeyError) as err:
            broken.append((start, str(err)))
            continue
        if start in expected and start != expected[-1] and len(vulns) != page_size:
            short_pages.append((start, len(vulns)))
        if start == 0 and page.get("totalResults") != total:
            warn(f"page 0 says totalResults={page.get('totalResults')}, the manifest says {total}")
        stored += len(vulns)
        for item in vulns:
            cve = item["cve"]
            published.setdefault(cve["id"], cve.get("published"))
    progress.done(f"{len(starts)} pages, {stored} CVEs")

    check(not broken, "all pages readable", f"unreadable pages: {len(broken)} {broken[:3]}")
    check(
        not short_pages,
        f"all non-final pages have {page_size} CVEs",
        f"non-final pages with fewer than {page_size} CVEs: {len(short_pages)} {short_pages[:3]}",
        level=warn,
    )

    unique = len(published)
    dups = stored - unique
    gap = total - unique  # positive: CVEs missing; negative: more than announced
    if gap == 0:
        ok(f"{unique} unique CVEs = {total} announced")
    elif gap < 0:
        ok(f"{unique} unique CVEs, {-gap} more than the {total} announced: NVD published CVEs while paginating")
    elif gap <= 500:
        warn(f"{unique} unique CVEs vs {total} announced ({gap} missing): rerun `download_data.py nvd` or accept the gap")
    else:
        fail(f"{unique} unique CVEs vs {total} announced ({gap} missing)")
    check(dups == 0, "no duplicated CVEs across pages", f"duplicated CVEs across pages: {dups}", level=warn)
    bad_ids = [i for i in published if not CVE_RE.match(i)]
    check(not bad_ids, "all ids well formed", f"malformed ids: {len(bad_ids)} (e.g. {bad_ids[:3]})")

    dates = pd.to_datetime(pd.Series(list(published.values())), errors="coerce", utc=True)
    nulls = int(dates.isna().sum())
    check(nulls == 0, "all published dates parse", f"unparseable published dates: {nulls}")
    if nulls < len(dates):
        ok(f"published range {dates.min().date()} -> {dates.max().date()}")
        lag = (pd.Timestamp(meta["downloaded_at"]) - dates.max()).days
        check(lag <= 14, f"newest CVE is {lag} days older than the download",
              f"newest CVE is {lag} days older than the download", level=warn)
    check(meta.get("complete") is True, "manifest says complete=true",
          "manifest says complete=false: run `python project/download_data.py nvd` to refresh it", level=warn)
    return published


# ---------------------------------------------------------------- cross checks
def check_cross(kev_ids: set[str], epss_ids: set[str], published: dict) -> None:
    section("cross-source")
    if not (kev_ids and epss_ids and published):
        warn("skipped: one of the three sources could not be read")
        return
    nvd_ids = set(published)
    kev_missing = sorted(kev_ids - nvd_ids)
    share = (len(kev_ids) - len(kev_missing)) / len(kev_ids) * 100
    check(share >= 99, f"KEV ids found in NVD: {share:.1f}%",
          f"KEV ids found in NVD: {share:.1f}% ({len(kev_missing)} missing, e.g. {kev_missing[:5]})", level=warn)
    epss_share = len(nvd_ids & epss_ids) / len(nvd_ids) * 100
    check(epss_share >= 90, f"NVD ids with an EPSS score: {epss_share:.1f}%",
          f"NVD ids with an EPSS score: {epss_share:.1f}% (rejected or very new CVEs have none; document it)", level=warn)
    kev_epss = len(kev_ids & epss_ids) / len(kev_ids) * 100
    check(kev_epss >= 95, f"KEV ids with an EPSS score: {kev_epss:.1f}%",
          f"KEV ids with an EPSS score: {kev_epss:.1f}%", level=warn)


def check_git() -> None:
    section("git")
    try:
        res = subprocess.run(
            ["git", "check-ignore", "-q", "project/data/raw/manifest.json"],
            cwd=ROOT.parent, capture_output=True,
        )
    except FileNotFoundError:
        warn("git not found, cannot check .gitignore")
        return
    check(res.returncode == 0, "project/data/raw/ is ignored by git",
          "project/data/raw/ is NOT ignored: add `project/data/raw/` to .gitignore before committing")


# ---------------------------------------------------------------- main
def main() -> int:
    info(f"Kevlar raw data check - {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    manifest = check_manifest()
    kev_ids = check_kev(manifest)
    epss_ids = check_epss(manifest)
    published = check_nvd(manifest)
    check_cross(kev_ids, epss_ids, published)
    check_git()

    section("summary")
    fails = [m for lvl, m in PROBLEMS if lvl == "FAIL"]
    warns = [m for lvl, m in PROBLEMS if lvl == "WARN"]
    info(f"{len(fails)} FAIL, {len(warns)} WARN")
    for m in fails:
        _emit("failure", m)
    for m in warns:
        _emit("warning", m)
    if not PROBLEMS:
        ok("Everything is complete and consistent")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
