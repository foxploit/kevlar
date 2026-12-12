#!/usr/bin/env python3
"""Fields supplied by the CNA that published each CVE: the ones known at publication time.

    python project/cna_fields.py

Reads project/data/raw/ (run download_data.py first), writes project/data/cna_fields.parquet
and prints an audit. The notebook (section 4) calls load_cna_fields(), which reads that cache
when it exists.

Why a separate file: measure_fields.py only records whether a CNA supplied CVSS/CWE (booleans),
and its "other" flags mean "any source but NVD", which can include third parties that add data
after publication (for example the ADP containers). Here "supplied by the CNA" is stricter:
the source of the metric, weakness or reference must equal the CVE's own sourceIdentifier.
When NVD itself is the sourceIdentifier there is no CNA, so those fields stay empty.

References: n_refs_total counts every source and LEAKS the label (every CVE in KEV carries a
link to the catalogue, added after it enters). It is kept for the audit only. The feature is
n_refs_cna: the CNA's own references, without links to KEV.

Caveat, as in measure_fields.py: the raw data is one snapshot, so a CNA that edited its record
after publication shows the edited value.
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path

import pandas as pd
from measure_fields import (
    AGE_BINS, AGE_LABELS, CVSS_KEYS, HORIZON, NVD_SOURCE, RAW, SNAPSHOT, START, WINDOW_END, load_kev,
)

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "data" / "cna_fields.parquet"
KEV_LINK = "known-exploited-vulnerabilities"  # part of the URL of CISA's KEV catalogue


def _cvss(metrics: dict, cna: str | None) -> tuple[str | None, float | None, bool]:
    """CNA's best CVSS (version, base score) and whether a third party also supplied one."""
    found, third_party = (None, None), False
    for key in CVSS_KEYS:  # newest version first
        for item in metrics.get(key) or []:
            src = item.get("source")
            if cna and src == cna:
                if found == (None, None):
                    data = item.get("cvssData") or {}
                    found = (data.get("version"), data.get("baseScore"))
            elif src != NVD_SOURCE:
                third_party = True
    return found[0], found[1], third_party


def _cwes(weaknesses: list, cna: str | None) -> tuple[list[str], bool]:
    mine, third_party = [], False
    for w in weaknesses or []:
        src = w.get("source")
        for d in w.get("description") or []:
            value = d.get("value", "")
            if not value.startswith("CWE-"):  # drops NVD-CWE-noinfo / NVD-CWE-Other
                continue
            if cna and src == cna:
                mine.append(value)
            elif src != NVD_SOURCE:
                third_party = True
    return mine, third_party


def build_cna_fields() -> pd.DataFrame:
    rows = []
    for path in sorted((RAW / "nvd").glob("page_*.json.gz")):
        page = json.loads(gzip.decompress(path.read_bytes()))
        for item in page["vulnerabilities"]:
            cve = item["cve"]
            src = cve.get("sourceIdentifier")
            cna = None if src in (None, NVD_SOURCE) else src
            version, score, cvss_3p = _cvss(cve.get("metrics") or {}, cna)
            cwes, cwe_3p = _cwes(cve.get("weaknesses"), cna)
            refs = cve.get("references") or []
            en = [d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"]
            rows.append(
                {
                    "cve_id": cve["id"],
                    "published": cve.get("published"),
                    "vuln_status": cve.get("vulnStatus"),  # audit only, never a feature
                    "source_id": src,
                    "cna_cvss_version": version,
                    "cna_cvss_score": score,
                    "cna_cwe_first": cwes[0] if cwes else None,
                    "cna_n_cwes": len(cwes),
                    "n_refs_total": len(refs),  # audit only, never a feature
                    "n_refs_cna": sum(
                        bool(cna) and r.get("source") == cna and KEV_LINK not in r.get("url", "").lower()
                        for r in refs
                    ),
                    "n_refs_nvd": sum(r.get("source") == NVD_SOURCE for r in refs),
                    "has_kev_link": any(KEV_LINK in r.get("url", "").lower() for r in refs),  # audit only
                    "desc_len": len(en[0]) if en else 0,
                    "cvss_third_party": cvss_3p,  # audit only: added by someone other than the CNA or NVD
                    "cwe_third_party": cwe_3p,  # audit only
                }
            )
    df = pd.DataFrame(rows)
    df["published"] = pd.to_datetime(df["published"], utc=True)
    df["cna_cvss_version"] = df["cna_cvss_version"].astype("string")
    df["cna_cvss_score"] = pd.to_numeric(df["cna_cvss_score"], errors="coerce")
    return df


def load_cna_fields(refresh: bool = False) -> pd.DataFrame:
    """The cached table when it exists, otherwise built from data/raw/ (about a minute)."""
    if OUT.exists() and not refresh:
        return pd.read_parquet(OUT)
    df = build_cna_fields()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(OUT, index=False)
    return df


def main() -> None:
    df = load_cna_fields(refresh=True)
    print(f"{len(df):,} CVEs read, written to {OUT.relative_to(ROOT.parent)}")
    df = df[(df["published"] >= START) & (df["vuln_status"] != "Rejected")].copy()
    added = df["cve_id"].map(load_kev())
    df["positive"] = added.notna() & (added <= df["published"] + HORIZON)
    age = ((SNAPSHOT - df["published"]).dt.total_seconds() // 86400).astype(int)
    df["age"] = pd.cut(age, bins=AGE_BINS, labels=AGE_LABELS)
    window = df[df["published"] <= WINDOW_END]

    df["has_cna_cvss"] = df["cna_cvss_score"].notna()
    df["has_cna_cwe"] = df["cna_cwe_first"].notna()
    df["has_nvd_ref"] = df["n_refs_nvd"] > 0
    window = df.loc[window.index]
    cols = ["has_cna_cvss", "has_cna_cwe", "cvss_third_party", "cwe_third_party", "has_nvd_ref"]

    print(f"\nModelling window: {len(window):,} CVEs. Share with each field (%):")
    print(window[cols].mean().mul(100).round(1).to_string())
    print(f"  no CNA at all (sourceIdentifier is NVD or missing): "
          f"{(window['source_id'].isin([NVD_SOURCE]) | window['source_id'].isna()).mean() * 100:.1f}%")

    print("\nKnown at publication? CNA fields should be flat by age; third-party ones should grow")
    print(df.groupby("age", observed=True)[cols].mean().mul(100).round(1).to_string())

    print("\nSame, positives vs negatives (window, by year)")
    print(window.groupby(["positive"])[cols].mean().mul(100).round(1).to_string())
    print(window.assign(year=window["published"].dt.year)
          .groupby(["year", "positive"])[cols].mean().mul(100).round(1).to_string())

    print("\nCNA CVSS versions (window):")
    print(window["cna_cvss_version"].value_counts(dropna=False).to_string())
    print("\nCNA CWE, top 8 (window):")
    print(window["cna_cwe_first"].value_counts(dropna=False).head(8).to_string())
    print("\nReferences: total, added by NVD and from the CNA (window)")
    print(window[["n_refs_total", "n_refs_nvd", "n_refs_cna", "desc_len"]].describe().round(1).to_string())
    print("\nMean references, positives vs negatives (window)")
    print(window.groupby("positive")[["n_refs_total", "n_refs_cna"]].mean().round(2).to_string())


if __name__ == "__main__":
    main()
