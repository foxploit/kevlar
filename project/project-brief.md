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

- **Organisation:** a mid-size services company in Spain (about 500 employees) with a mixed infrastructure of Windows and Linux servers, workstations and network equipment. It has a security team of six people. The company is fictional but plausible; its software inventory is simulated (see 2.2).
- **Department:** the vulnerability management team, two people inside the security team. They decide which newly published vulnerabilities are patched urgently and which wait for the normal patching cycle.
- **Stakeholder:** the vulnerability management lead. They review the list every Monday morning and can change the urgent patching queue for that week. They cannot change the patching capacity of the infrastructure teams.

### 2.2 Decision to support

With this, the vulnerability management lead will decide **which newly published CVEs enter the urgent patching queue each week**.

Constraints:

- **Capacity:** the team can push about 20 urgent CVEs per week for the company's software. This figure is an assumption of this project, not a measured one; it sets the list size *k* used to evaluate the model.
- **No real inventory:** the company's software is not available. The model is trained on the whole catalogue and the list is filtered at deployment with a configuration file of vendors and products.
- **Information at decision time:** only what is known when the CVE is published can be used (see the leakage issues in section 1).
- **Delayed labels:** whether a CVE enters KEV within 90 days is only known 90 days later, so recent CVEs cannot be evaluated yet.
- **Impact of errors:** a missed exploited CVE leaves systems exposed, and a false alarm wastes scarce patching capacity. The list supports the decision and does not replace the analyst's judgement. The data are public vulnerability records and contain no personal data.

Alternatives to a data solution, measured on the modelling window: patching by CVSS >= 9 flags 12.2% of CVEs and catches 40.9% of the exploited ones; patching by CVSS >= 7 catches 88.1% but flags 49.9% of all CVEs, far above the team's capacity. Patching everything is not possible. Manual triage of vendor advisories is the other option, but it does not scale to about 25,000 new CVEs a year.

### 2.3 Hypotheses

### 2.4 KPIs

## 3. Solution design

### 3.1 Solution type

### 3.2 Architecture

## 4. Self-check

## 5. References

- National Institute of Standards and Technology. (2026). *National Vulnerability Database, CVE API 2.0* [Data set]. https://nvd.nist.gov/developers/vulnerabilities
- Cybersecurity and Infrastructure Security Agency. (2026). *Known Exploited Vulnerabilities Catalog* [Data set]. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Forum of Incident Response and Security Teams. (2026). *Exploit Prediction Scoring System (EPSS)* [Data set]. https://www.first.org/epss/

This product uses data from the NVD API but is not endorsed or certified by the NVD.
