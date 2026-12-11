## Executive summary

- **Decision:** which new CVEs enter the urgent patching queue each week (about 20 fit).
- **Problem:** only 0.31% of CVEs enter CISA's exploited catalogue within 90 days. CVSS >= 9 catches 40.9% of them while flagging 12.2% of CVEs; CVSS >= 7 flags 49.9%.
- **Solution:** an engine that ranks each new CVE and gives the lead a top-20 list every Monday, plus a dashboard.
- **Expected result:** more exploited CVEs caught than by CVSS alone; if not, no model is deployed.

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

- **Class imbalance:** 645 positives out of 208,073 CVEs (0.31%); the window starts when KEV starts, on 2021-11-03.
- **KEV before NVD:** 219 of the 645 positives were already in KEV at publication. K1 is reported with all 645 (K1a) and with the 426 that enter later (K1b), because the lead already knows the first group (see 2.4).
- **Missing and mixed values:** 19,509 rejected CVEs (4.4%) are excluded; 1.5% lack CVSS and 2.4% lack CWE; CVSS versions are mixed.
- **Leakage:** EPSS holds the scores of 2026-12-10, and CVSS and CWE are download-time values, often filled days after publication.
- **Volume shift:** 119,440 CVEs in 2026 against 49,972 in 2025 (x2.4); a time-based split is needed.
- **Coverage bias (KEV):** KEV lists exploitation reported to CISA, so a CVE outside it is "not known to be exploited", and it leans towards US federal software. The model may underrate software less present there; the effect by vendor is measured once vendors are extracted.

## 2. Business problem

### 2.1 Organisation, department and stakeholder

- **Organisation:** a fictional Spanish services company of about 500 employees with a security team of six; its software inventory is simulated.
- **Department:** vulnerability management, two people, who decide which new vulnerabilities are patched urgently.
- **Stakeholder:** the vulnerability management lead, who reviews the list every Monday and can change that week's urgent queue.

### 2.2 Decision to support

With this, the vulnerability management lead will decide **which newly published CVEs enter the urgent patching queue each week**.

- **Capacity:** about 20 urgent CVEs per week, an assumption; it sets the list size *k*.
- **No real inventory:** the model is trained on the whole catalogue and the list is filtered with a vendor and product configuration file.
- **Timing and errors:** only fields known at publication can be used and the label arrives 90 days later; a missed exploited CVE leaves systems exposed, a false alarm wastes capacity. No personal data are involved.

Alternatives, measured on the window: CVSS >= 9 flags 12.2% of CVEs and catches 40.9% of the exploited ones; CVSS >= 7 catches 88.1% but flags 49.9%, beyond capacity. Manual triage does not scale to 50,000 CVEs a year.

### 2.3 Hypotheses

**Pooled recall@20** is the share of CVEs entering KEV within 90 days that appear in the top 20 of their publication week, pooled over the test period. Priority: H1, H3, H2, H4.

| | |
|---|---|
| **H1** | *Statement*: CVSS alone ranks exploited CVEs poorly; adding CWE, references and description length raises recall@20. |
| Metric | Pooled recall@20 in the test year, CVSS-only against model. |
| Expected direction | Model clearly higher. |
| How you test it | Time-based split; bar chart with bootstrap interval. |
| If true → | The lead uses the model's list. |
| If false → | The lead keeps CVSS plus simple rules. |

| | |
|---|---|
| **H2** | *Statement*: exploited CVEs concentrate in few vendors. |
| Metric | Share of positives held by the ten top vendors, against their share of all CVEs, in the test year. |
| Expected direction | Over 40% of positives against under 15% of CVEs. |
| How you test it | Lorenz curve and top-ten table. |
| If true → | Priority to those vendors. |
| If false → | Vendor is not a priority signal. |

| | |
|---|---|
| **H3** | *Statement*: some CWEs have a much higher exploited share. |
| Metric | Positive rate per CWE (at least 200 CVEs) against 0.31%, as lift. |
| Expected direction | A few CWEs at several times the overall rate. |
| How you test it | Table and bar chart. |
| If true → | The lead raises priority for those CWEs. |
| If false → | CWE is not a priority rule. |

| | |
|---|---|
| **H4** | *Statement*: a model trained on past years still works the next year. |
| Metric | Relative drop in pooled recall@20 between cross-validation and the next year. |
| Expected direction | Below 20%. |
| How you test it | Train up to year Y, test on Y+1; line chart. |
| If true → | Retrain yearly. |
| If false → | Retrain quarterly and monitor weekly. |

### 2.4 KPIs

| KPI | Definition and formula | Grain | Compared by | Target |
|---|---|---|---|---|
| **K1 Pooled recall@20** (H1) | Positives in the weekly top 20 over all positives. **K1a**: all positives. **K1b**: only those entering KEV after publication | Test period, pooled | CVSS and model | K1b decides H1: above CVSS |
| **K2 Load at 80% recall** (H1) | Smallest share of CVEs flagged to catch 80% of positives | Test period | CVSS and model | Well below CVSS |
| **K3 Precision@20** | Positives in the top 20 over 20 times the number of weeks | Weekly list, pooled | CVSS and model | Above CVSS; ceiling about 13% |
| **K4 PR-AUC** | Average precision over all CVEs | CVE | CVSS and model | Above CVSS; chance is 0.31% |
| **K5 Yearly stability** (H4) | (Recall@20 in cross-validation − recall@20 next year) / recall@20 in cross-validation | Test year | Year | Below 20% |

All KPIs use the last year of the window. K1 is the main KPI, K3 shows its cost in false alarms, K2 turns the gap into patching work and K4 compares models. The 219 positives already in KEV count only in K1a; K2 to K5 use the K1b base. Numeric targets are set in the modelling notebook once the baseline is measured.

## 3. Solution design

### 3.1 Solution type

The main solution is an **analytical engine** with a **management dashboard** as its output.

- **Inputs:** CVEs published last week (NVD), KEV status, EPSS if dated snapshots remove the leakage, and the stack configuration file; only fields known at the prediction moment.
- **Logic:** a model trained with a time-based split scores each CVE by its chance of entering KEV within 90 days; the list is filtered by stack and ranked, with CVSS as reference.
- **Outputs:** the weekly top 20 and a dashboard of K1 to K5.

A what-if layer was left out for scope.

### 3.2 Architecture

```mermaid
flowchart LR
    A[Source<br/>NVD API, KEV JSON, EPSS CSV] --> B[Ingestion<br/>download script, full and weekly incremental]
    B --> C[Cleaning & quality<br/>kevlar package, consistency check]
    C --> D[Data model<br/>parquet, one row per CVE + CVE-product table]
    CFG[Stack configuration<br/>vendors and products] --> E
    D --> E[Analytics / engine<br/>scikit-learn pipeline + CVSS reference]
    E --> F[Dashboard<br/>static HTML with plotly: top 20 + K1-K5]
    F --> G((Vulnerability management lead<br/>Monday decision))
```

| Layer | What it does in your project | Tool | Refresh |
|---|---|---|---|
| Source | NVD, KEV and EPSS records | NVD CVE API 2.0, KEV JSON, EPSS CSV | Daily; KEV when CISA adds |
| Ingestion | Resumable download with manifest; full for history, incremental weekly | `download_data.py` | Weekly, Monday |
| Cleaning & quality | Drops rejected CVEs, derives target and features; stops if the check fails | `kevlar` package, `check_data.py` | Each ingestion |
| Data model | One row per CVE plus a CVE-vendor-product bridge table | Parquet, pandas | Each cleaning |
| Analytics / engine | Scores, filters by stack, ranks; computes the CVSS ranking and K1 to K5 | scikit-learn pipeline in `project/model.joblib` | Weekly; retrained as H4 decides |
| Dashboard | Top 20 and KPIs of both rankings on one page | Static HTML with plotly | Weekly |

**Operation.** One manual batch every Monday before the lead's review. The model is retrained yearly if the drop in recall@20 is below 20%, and quarterly otherwise. The lead owns the list and *k*; the security team owns the pipeline, model and stack file.

**Storage.** Everything lives in `foxploit/kevlar` under `project/`; raw downloads are git-ignored and rebuilt with `download_data.py`; parquet and model are committed if under 50 MB. Cleaning code sits in the importable `kevlar` package.

**Format changes.** The consistency check fails, the batch stops without a new list and the previous list stays dated.

| Risk | Effect | Mitigation |
|---|---|---|
| NVD analyses late, so CVSS and CWE are empty | Worse ranking | Prediction moment set by field completeness |
| Late labels; future information in features | Optimistic metrics | Time-based split, KPIs on CVEs at least 90 days old, dated EPSS or none |
| Drift (volume x2.4 in 2026) | Recall@20 falls unnoticed | K5, retraining as H4 decides, recall@20 on the dashboard |
| The lead over-trusts the list | An exploited CVE outside the top 20 is read as safe | Dashboard states recall@20; CVSS shown beside each CVE |

## 4. Self-check

| Criterion | Level | Evidence | Gap to the next level |
|---|---|---|---|
| Dataset | Distinction | Complete card, licences, quantified issues, EPSS joined, limits and their effect on the decision | KEV bias by vendor not measured yet |
| Problem framing | Merit | Stakeholder, decision, constraints, measured alternatives (2.1, 2.2) | Strategy fit; infrastructure teams' workload |
| Hypotheses and KPIs | Merit, close to Distinction | Four prioritised hypotheses; five KPIs with trade-offs (2.3, 2.4) | Numeric targets not set yet |
| Solution and architecture | Merit | Type chosen; all layers, refresh, ownership, risks (3.1, 3.2) | Layers not compared with alternatives |
| Communication | Merit, close to Distinction | Executive summary, card, diagram, APA sources, within the length limit | The summary is not a full page |

## 5. References

- National Institute of Standards and Technology. (2026). *National Vulnerability Database, CVE API 2.0* [Data set]. https://nvd.nist.gov/developers/vulnerabilities
- Cybersecurity and Infrastructure Security Agency. (2026). *Known Exploited Vulnerabilities Catalog* [Data set]. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Forum of Incident Response and Security Teams. (2026). *Exploit Prediction Scoring System (EPSS)* [Data set]. https://www.first.org/epss/

This product uses data from the NVD API but is not endorsed or certified by the NVD.
