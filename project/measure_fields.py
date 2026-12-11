#!/usr/bin/env python3
"""Measure how complete the NVD fields are, by CVE age and by publication year.

    python project/measure_fields.py

Reads project/data/raw/nvd (run download_data.py first) and writes a small table to
project/data/field_completeness.csv, which the modelling notebook reads (section 2.1).

The download is a snapshot of one day, so completeness by age is a proxy for what NVD had
filled at each delay after publication, not an exact history. A CNA score or weakness
(type "Secondary") exists from the first day; an NVD one (type "Primary") arrives after the
analysis, so the split tells which values can be known at publication.
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "field_completeness.csv"

SNAPSHOT = pd.Timestamp("2026-12-10T14:47:00Z")  # NVD server timestamp of the download
START = pd.Timestamp("2021-11-03", tz="UTC")  # KEV starts: first label-able CVE
WINDOW_END = pd.Timestamp("2026-09-11T23:59:59Z")  # last CVE with a full 90-day label
CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
AGE_BINS = [-1, 1, 7, 30, 90, 365, 10**6]
AGE_LABELS = ["0-1 d", "2-7 d", "8-30 d", "31-90 d", "91-365 d", ">365 d"]
FLAGS = ["cvss_any", "cvss_nvd", "cvss_cna", "cwe_any", "cwe_cna", "cpe"]


def has_cvss_type(metrics: dict, kind: str) -> bool:
    return any(i.get("type") == kind for key in CVSS_KEYS for i in metrics.get(key) or [])


def load() -> pd.DataFrame:
    rows = []
    for path in sorted((RAW / "nvd").glob("page_*.json.gz")):
        page = json.loads(gzip.decompress(path.read_bytes()))
        for item in page["vulnerabilities"]:
            cve = item["cve"]
            metrics = cve.get("metrics") or {}
            cwes = [
                (w.get("type"), d.get("value", ""))
                for w in cve.get("weaknesses") or []
                for d in w.get("description") or []
                if d.get("value", "").startswith("CWE-")  # drops NVD-CWE-noinfo / Other
            ]
            rows.append(
                {
                    "cve_id": cve["id"],
                    "published": cve.get("published"),
                    "vuln_status": cve.get("vulnStatus"),
                    "cvss_any": any(metrics.get(k) for k in CVSS_KEYS),
                    "cvss_nvd": has_cvss_type(metrics, "Primary"),
                    "cvss_cna": has_cvss_type(metrics, "Secondary"),
                    "cwe_any": bool(cwes),
                    "cwe_cna": any(t == "Secondary" for t, _ in cwes),
                    "cpe": any(
                        n.get("cpeMatch")
                        for c in cve.get("configurations") or []
                        for n in c.get("nodes") or []
                    ),
                }
            )
    df = pd.DataFrame(rows)
    df["published"] = pd.to_datetime(df["published"], utc=True)
    return df


def summarise(df: pd.DataFrame, by) -> pd.DataFrame:
    g = df.groupby(by, observed=True)
    out = g[FLAGS].mean().mul(100).round(1)
    out.insert(0, "n", g.size())
    out["analyzed"] = (
        g["vuln_status"].apply(lambda s: s.isin(["Analyzed", "Modified"]).mean() * 100).round(1)
    )
    return out


def source_split(df: pd.DataFrame, cna: str, any_: str) -> dict:
    """Share of CVEs by who provides the value: CNA at publication, only NVD later, or none."""
    return {
        "from the CNA (known at publication)": round(df[cna].mean() * 100, 1),
        "only from NVD (arrives later)": round((df[any_] & ~df[cna]).mean() * 100, 1),
        "none yet": round((~df[any_]).mean() * 100, 1),
    }


def main() -> None:
    df = load()
    print(f"{len(df):,} CVEs read")
    df = df[(df["published"] >= START) & (df["vuln_status"] != "Rejected")].copy()
    age_days = ((SNAPSHOT - df["published"]).dt.total_seconds() // 86400).astype(int)
    df["age"] = pd.cut(age_days, bins=AGE_BINS, labels=AGE_LABELS)
    df["year"] = df["published"].dt.year
    print(f"{len(df):,} non-rejected CVEs published since {START.date()}")

    by_age = summarise(df, "age")
    by_year = summarise(df, "year")
    window = df[df["published"] <= WINDOW_END]

    print("\nPercent of CVEs with each field filled, by age at download (all, window or not)")
    print(by_age.to_string())
    print("\nSame, by publication year (the final state of each year)")
    print(by_year.to_string())
    print(f"\nModelling window: {len(window):,} CVEs. Who provides the value:")
    cvss = source_split(window, "cvss_cna", "cvss_any")
    cwe = source_split(window, "cwe_cna", "cwe_any")
    print(pd.DataFrame({"CVSS %": cvss, "CWE %": cwe}).to_string())

    table = pd.concat(
        [by_age.reset_index().rename(columns={"age": "group"}).assign(group_type="age"),
         by_year.reset_index().rename(columns={"year": "group"}).assign(group_type="year")]
    )
    table = table[["group_type", "group"] + [c for c in table.columns if c not in ("group_type", "group")]]
    table.to_csv(OUT, index=False)
    print(f"\nWrote {OUT.relative_to(ROOT.parent)} ({len(table)} rows)")


if __name__ == "__main__":
    main()
