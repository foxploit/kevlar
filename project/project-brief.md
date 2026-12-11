## 1. Dataset

| Field | Answer |
|---|---|
| Name | Kevlar dataset: CVE + CISA KEV + EPSS |
| Publisher and URL | NIST NVD (https://nvd.nist.gov); CISA KEV (https://www.cisa.gov/known-exploited-vulnerabilities-catalog); FIRST EPSS (https://www.first.org/epss) |
| Licence (exact name and link) | NVD: public domain per NIST (https://nvd.nist.gov/developers/start-here), with a not-endorsed-by-NVD notice required; CISA KEV: U.S. Government Works (https://www.usa.gov/government-works); FIRST EPSS: free to use, attribution requested (https://www.first.org/epss/) |
| Download date and version or last update | NVD: 2026-12-10, CVE API 2.0 (server timestamp 2026-12-10T14:47Z). KEV: catalogue version 2026.12.09, downloaded 2026-12-10. EPSS: model v2026.06.15, scores of 2026-12-10, downloaded 2026-12-10 |
| Grain: what is one row? | One CVE (one vulnerability identifier); the three sources are joined on it |
| Period covered | NVD: CVEs published 1988-10-01 to 2026-12-10 (82% since 2017). KEV: entries added 2021-11-03 to 2026-12-09. Modelling window: CVEs published 2021-11-03 to 2026-09-11 |
| Size: rows × columns, MB | NVD: 444,717 × 12 extracted fields (232 MB of gzipped JSON). KEV: 1,821 × 12 (1.9 MB). EPSS: 424,895 × 3 (3.0 MB). Modelling window: 208,073 rows |
| Key columns: dates, dimensions, measures, candidate target | Dates: `published`, `last_modified` (NVD), `dateAdded` (KEV). Dimensions: `cwe_first`, `cvss_severity`, `cvss_version`, `vuln_status` (NVD); vendor and product still to be derived from the NVD configurations. Measures: `cvss_score`, `epss`, `percentile`, `n_references`, `desc_len`. Candidate target: `in_kev_90d` = the CVE enters KEV on or before 90 days after its NVD publication date |
| Known quality issues you already spotted | See the list below the table |
| Other sources you plan to join, if any | EPSS and KEV are already joined. FIRST also publishes dated EPSS snapshots that may remove the EPSS leakage; to be checked |

Quality issues measured on the downloaded data:

- **Extreme class imbalance:** 1,821 CVEs (0.41% of NVD) are in KEV. In the modelling window there are 645 positives out of 208,073 CVEs (0.31%, about 1 in 323).
- **KEV starts in November 2021:** older CVEs cannot be labelled positive by construction, so the window starts on 2021-11-03.
- **KEV before NVD:** 248 KEV CVEs (13.6%) were added before their NVD publication date (down to -291 days). In the window, 219 of the 645 positives were already in KEV at publication; they are labelled positive and treated as a separate case in the modelling notebook.
- **Rejected CVEs:** 19,509 (4.4%) are excluded.
- **Missing values:** 1.5% of non-rejected CVEs have no CVSS score and 2.4% no CWE. 26,128 CVEs are not analysed yet (Received, Awaiting Analysis, Undergoing Analysis) and 69,752 (15.7%) are "Deferred".
- **Mixed CVSS versions:** V3.1 58.8%, V2 17.0%, V4.0 12.6%, V3.0 10.2%. Scores are not directly comparable across versions.
- **Leakage (EPSS):** the EPSS file holds the scores of 2026-12-10, not of each publication date, so using it to predict past KEV entries leaks information.
- **Leakage (NVD fields):** CVSS, CWE, configurations and status are the values at download time; many are filled in days or weeks after publication. The prediction moment must be fixed in the modelling notebook.
- **Volume shift:** 119,440 CVEs were published in 2026 against 49,972 in 2025 (x2.4), so a time-based split is needed.
- **Coverage:** EPSS covers 99.93% of non-rejected CVEs (424,895 of 425,208); every KEV CVE is in NVD and EPSS.
- **Today's rule:** patching everything with CVSS >= 9 flags 12.2% of the window with 1.04% precision and 40.9% recall; CVSS >= 7 flags 49.9% with 0.55% precision and 88.1% recall.

## 2. Business problem

### 2.1 Organisation, department and stakeholder

### 2.2 Decision to support

### 2.3 Hypotheses

### 2.4 KPIs

## 3. Solution design

### 3.1 Solution type

### 3.2 Architecture

## 4. Self-check

## 5. References
