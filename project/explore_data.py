#!/usr/bin/env python3
"""Explore the raw Kevlar sources and print the numbers for the dataset card.

    python project/explore_data.py

Reads project/data/raw/ (run download_data.py first). Writes nothing.
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw"
HORIZON_DAYS = 90
CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def title(text: str) -> None:
    print(f"\n{'=' * 70}\n{text}\n{'=' * 70}")


def dir_size_mb(path: Path) -> float:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) / 1e6


# ---------------------------------------------------------------- loaders
def best_cvss(metrics: dict) -> tuple:
    """First CVSS version available, newest first; prefer the Primary (NVD) score."""
    for key in CVSS_KEYS:
        items = metrics.get(key)
        if items:
            item = next((i for i in items if i.get("type") == "Primary"), items[0])
            data = item.get("cvssData", {})
            severity = data.get("baseSeverity") or item.get("baseSeverity")
            return key.replace("cvssMetric", ""), data.get("baseScore"), severity
    return None, None, None


def load_nvd() -> pd.DataFrame:
    rows = []
    for path in sorted((RAW / "nvd").glob("page_*.json.gz")):
        page = json.loads(gzip.decompress(path.read_bytes()))
        for item in page["vulnerabilities"]:
            cve = item["cve"]
            version, score, severity = best_cvss(cve.get("metrics", {}))
            cwes = [
                d["value"]
                for w in cve.get("weaknesses", [])
                for d in w.get("description", [])
            ]
            desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), None)
            rows.append(
                {
                    "cve_id": cve["id"],
                    "published": cve.get("published"),
                    "last_modified": cve.get("lastModified"),
                    "vuln_status": cve.get("vulnStatus"),
                    "cvss_version": version,
                    "cvss_score": score,
                    "cvss_severity": severity,
                    "cwe_first": cwes[0] if cwes else None,
                    "n_cwes": len(cwes),
                    "n_references": len(cve.get("references", [])),
                    "n_configurations": len(cve.get("configurations", [])),
                    "desc_len": len(desc) if desc else None,
                }
            )
    df = pd.DataFrame(rows)
    df["published"] = pd.to_datetime(df["published"], utc=True)
    df["last_modified"] = pd.to_datetime(df["last_modified"], utc=True)
    return df


def load_kev() -> pd.DataFrame:
    data = json.loads((RAW / "kev" / "known_exploited_vulnerabilities.json").read_text())
    df = pd.DataFrame(data["vulnerabilities"])
    df["dateAdded"] = pd.to_datetime(df["dateAdded"], utc=True)
    return df


def load_epss() -> pd.DataFrame:
    return pd.read_csv(RAW / "epss" / "epss_scores-current.csv.gz", comment="#")


# ---------------------------------------------------------------- report
def main() -> None:
    manifest = json.loads((RAW / "manifest.json").read_text())

    title("MANIFEST")
    for name, info in manifest.items():
        print(name, {k: v for k, v in info.items() if k not in ("sha256", "file")})

    title("RAW FILE SIZES (MB)")
    for name in ("nvd", "kev", "epss"):
        print(f"{name}: {dir_size_mb(RAW / name):.1f}")

    nvd, kev, epss = load_nvd(), load_kev(), load_epss()

    title("NVD")
    print("rows x columns:", nvd.shape)
    print("unique cve_id:", nvd["cve_id"].nunique(), "| duplicated ids:", nvd["cve_id"].duplicated().sum())
    print("published range:", nvd["published"].min().date(), "->", nvd["published"].max().date())
    print("\nCVEs per year of publication (last 8 years):")
    print(nvd["published"].dt.year.value_counts().sort_index().tail(8).to_string())
    print("\nvuln_status:")
    print(nvd["vuln_status"].value_counts(dropna=False).to_string())

    rejected = nvd["vuln_status"].eq("Rejected")
    valid = nvd[~rejected]
    print(f"\nRejected CVEs: {int(rejected.sum())} (excluded from the shares below)")
    print("\nCVSS version used (valid CVEs, %):")
    print((valid["cvss_version"].value_counts(dropna=False, normalize=True) * 100).round(2).to_string())
    print("\nnull share per column (valid CVEs, %):")
    print((valid.isna().mean() * 100).round(2).to_string())
    print("\nmemory of the loaded table (MB):", round(nvd.memory_usage(deep=True).sum() / 1e6, 1))

    title("CISA KEV")
    print("rows x columns:", kev.shape)
    print("unique cveID:", kev["cveID"].nunique(), "| duplicated:", kev["cveID"].duplicated().sum())
    print("dateAdded range:", kev["dateAdded"].min().date(), "->", kev["dateAdded"].max().date())
    print("\nadded per year:")
    print(kev["dateAdded"].dt.year.value_counts().sort_index().to_string())
    if "knownRansomwareCampaignUse" in kev:
        print("\nknownRansomwareCampaignUse:")
        print(kev["knownRansomwareCampaignUse"].value_counts().to_string())

    title("EPSS")
    print("rows x columns:", epss.shape, "| unique cve:", epss["cve"].nunique(), "| nulls:", int(epss.isna().sum().sum()))
    print(epss[["epss", "percentile"]].describe().round(4).to_string())

    title("JOIN CHECKS")
    nvd_ids, kev_ids, epss_ids = set(nvd["cve_id"]), set(kev["cveID"]), set(epss["cve"])
    valid_ids = set(valid["cve_id"])
    print("KEV ids found in NVD:", len(kev_ids & nvd_ids), "of", len(kev_ids))
    print("NVD ids found in EPSS:", len(nvd_ids & epss_ids), "of", len(nvd_ids))
    print("valid (non-rejected) NVD ids found in EPSS:", len(valid_ids & epss_ids), "of", len(valid_ids))

    title(f"TARGET: enters KEV on or before {HORIZON_DAYS} days after NVD publication")
    df = nvd.merge(kev[["cveID", "dateAdded"]], left_on="cve_id", right_on="cveID", how="left")
    df["in_kev"] = df["dateAdded"].notna()
    df["days_to_kev"] = (df["dateAdded"] - df["published"]).dt.days
    # NaN (not in KEV) compares False, negative days (already in KEV at publication) are positives.
    df["target"] = df["days_to_kev"] <= HORIZON_DAYS

    kev_start = kev["dateAdded"].min()
    downloaded = pd.Timestamp(manifest["nvd"]["downloaded_at"])
    cutoff = downloaded - pd.DateOffset(days=HORIZON_DAYS)
    print(f"KEV starts: {kev_start.date()} | cutoff (download - {HORIZON_DAYS} days): {cutoff.date()}")

    print("\nKEV CVEs (any time):", int(df["in_kev"].sum()), f"({df['in_kev'].mean() * 100:.3f}% of all NVD)")
    print("days from NVD publication to KEV addition, among KEV CVEs:")
    print(df.loc[df["in_kev"], "days_to_kev"].describe().round(1).to_string())
    print("KEV added BEFORE NVD publication (negative days):", int((df["days_to_kev"] < 0).sum()))
    for d in (30, 90, 180, 365):
        share = (df.loc[df["in_kev"], "days_to_kev"] <= d).mean() * 100
        print(f"  KEV CVEs with days_to_kev <= {d}: {share:.1f}%")

    window = df[(df["published"] >= kev_start) & (df["published"] <= cutoff) & ~df["vuln_status"].eq("Rejected")].copy()
    pos = window["target"]
    print(f"\nMODELLING WINDOW: published {kev_start.date()} -> {cutoff.date()}, non-rejected")
    print(f"rows: {len(window)}")
    print(f"positives: {int(pos.sum())} ({pos.mean() * 100:.3f}%), about 1 in {round(1 / pos.mean())}")
    print("  already in KEV at publication (days < 0):", int((window["days_to_kev"] < 0).sum()))
    print(f"  added 0..{HORIZON_DAYS} days after publication:", int(window["days_to_kev"].between(0, HORIZON_DAYS).sum()))
    print("positives with no CVSS score:", int((pos & window["cvss_score"].isna()).sum()))

    print("\nwindow by publication year (positives, rate %, rows):")
    by_year = window.groupby(window["published"].dt.year)["target"].agg(["sum", "mean", "size"])
    by_year["mean"] = (by_year["mean"] * 100).round(3)
    by_year.columns = ["positives", "rate_%", "cves"]
    print(by_year.to_string())

    print("\nTODAY'S RULE as baseline (patch everything with CVSS >= threshold), on the window:")
    for thr in (9.0, 7.0):
        flagged = window["cvss_score"] >= thr
        precision = window.loc[flagged, "target"].mean() * 100
        recall = flagged[pos].mean() * 100
        print(f"  CVSS >= {thr}: flags {flagged.mean() * 100:.1f}% of CVEs, precision {precision:.2f}%, recall {recall:.1f}%")


if __name__ == "__main__":
    main()
