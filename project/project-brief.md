## Executive summary

- **Decision:** which newly published CVEs enter the urgent patching queue each week; the team can take about 20 (an assumption).
- **Problem:** only 0.31% of CVEs (645 of 208,073) enter CISA's exploited catalogue within 90 days. Patching by CVSS >= 9 flags 12.2% of CVEs and catches 40.9% of them; CVSS >= 7 flags 49.9%, far above capacity.
- **Solution:** an engine that scores each new CVE and gives the lead a top-20 list every Monday, with a dashboard that tracks it against the CVSS ordering.
- **Expected result:** the list catches more exploited CVEs than CVSS alone; if not, the lead keeps CVSS and no model is deployed.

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
- **KEV before NVD:** 248 KEV CVEs (13.6%) were added before their NVD publication date (down to -291 days). In the window, 219 of the 645 positives were already in KEV at publication; they are labelled positive, and K1 is reported both with all 645 positives and with the 426 that enter KEV after publication (see 2.4), because the lead already knows the first group from KEV.
- **Rejected CVEs:** 19,509 (4.4%) are excluded.
- **Missing values:** 1.5% of non-rejected CVEs have no CVSS score and 2.4% no CWE. 26,128 CVEs are not analysed yet (Received, Awaiting Analysis, Undergoing Analysis) and 69,752 (15.7%) are "Deferred".
- **Mixed CVSS versions:** V3.1 58.8%, V2 17.0%, V4.0 12.6%, V3.0 10.2%. Scores are not directly comparable across versions.
- **Leakage (EPSS):** the EPSS file holds the scores of 2026-12-10, not of each publication date, so using it to predict past KEV entries leaks information.
- **Leakage (NVD fields):** CVSS, CWE, configurations and status are the values at download time; many are filled in days or weeks after publication. The prediction moment must be fixed in the modelling notebook.
- **Volume shift:** 119,440 CVEs were published in 2026 against 49,972 in 2025 (x2.4), so a time-based split is needed.
- **Coverage:** EPSS covers 99.93% of non-rejected CVEs (424,895 of 425,208); every KEV CVE is in NVD and EPSS.
- **Coverage bias (KEV):** KEV lists exploitation observed and reported to CISA, not all exploitation, so a CVE outside it means "not known to be exploited" and the catalogue leans towards software used by US federal agencies. The model learns what CISA tends to list and may underrate software less present there, such as products common in Spanish companies; the effect by vendor is measured once vendors are extracted in the modelling deliverable.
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

Alternatives to a data solution, measured on the modelling window: patching by CVSS >= 9 flags 12.2% of CVEs and catches 40.9% of the exploited ones; patching by CVSS >= 7 catches 88.1% but flags 49.9% of all CVEs, far above the team's capacity. Patching everything is not possible. Manual triage of vendor advisories is the other option, but it does not scale to about 50,000 new CVEs a year (49,972 in 2025).

### 2.3 Hypotheses

Evaluation metric for H1 and H4: **pooled recall@20**, the share of the CVEs that enter KEV within 90 days that appear among the 20 highest-ranked CVEs of their publication week, counted over all weeks of the test period together (a single week has only about 2.6 positives). It is reported twice: over all positives and over those that enter KEV after publication, because the lead already knows from KEV the ones that were listed at publication (see 2.4). Hypotheses are listed by priority: H1 decides whether a model is needed at all, H3 and H2 decide what the lead looks at, and H4 decides how often the model must be maintained.

| | |
|---|---|
| **H1** | *Statement*: ranking by CVSS alone orders the exploited CVEs poorly, and adding CWE, number of references and description length raises recall@20. |
| Metric | Pooled recall@20 over the test year, for a CVSS-only ranking (ties broken at random) against a model that also uses those features. |
| Expected direction | The model is clearly higher than CVSS alone. |
| How you test it | Time-based split (train on earlier years, test on the last year of the window); bar chart of pooled recall@20 per ranking with a bootstrap interval over weeks. |
| If true → | The lead uses the model's list instead of sorting by CVSS. |
| If false → | The lead keeps the CVSS ordering plus simple rules and no model is deployed. |

| | |
|---|---|
| **H2** | *Statement*: exploited CVEs are concentrated in a small number of vendors. |
| Metric | Share of positives held by the ten vendors with most positives in the training years, against the share of all CVEs those vendors hold, measured in the test year. |
| Expected direction | The ten vendors hold a much larger share of positives (over 40%) than of all CVEs (under 15%). |
| How you test it | Concentration (Lorenz) curve and a table of the top ten vendors; check that the same vendors still lead in the test year. |
| If true → | The lead gives priority to new CVEs of those vendors and keeps their products under closer watch. |
| If false → | Vendor is dropped as a priority signal and the lead does not prioritise by vendor. |

| | |
|---|---|
| **H3** | *Statement*: some weakness types (CWE) have a much higher share of exploited CVEs than the rest. |
| Metric | Positive rate per CWE, for CWEs with at least 200 CVEs in the window, against the overall 0.31%; reported as lift with a 95% confidence interval. |
| Expected direction | A handful of CWEs reach several times the overall rate. |
| How you test it | Table and bar chart of the CWEs with highest lift and their intervals; the same ranking recomputed on training years only and checked on the test year. |
| If true → | The lead raises the priority of new CVEs of those weakness types. |
| If false → | CWE is not used as a priority rule and its weight in the model is questioned. |

| | |
|---|---|
| **H4** | *Statement*: the relation between CVE features and exploitation is stable enough that a model trained on past years still works the next year. |
| Metric | Relative drop in pooled recall@20 between cross-validation inside the training years and the following year. |
| Expected direction | A moderate drop, below 20%. |
| How you test it | Train up to year Y and test on Y+1 for each year with enough positives; line chart of pooled recall@20 per test year. |
| If true → | The model is retrained once a year. |
| If false → | The model is retrained every quarter and its recall@20 is monitored week by week. |

### 2.4 KPIs

All KPIs are computed on the test period (the last year of the modelling window), once for a CVSS-only ranking and once for the model, so that every figure has a reference.

| KPI | Definition and formula | Grain | Compared by | Target |
|---|---|---|---|---|
| **K1 Pooled recall@20** (H1) | Positives inside the weekly top 20, divided by all positives of the test period. Reported twice: **K1a** over all positives, and **K1b** over the positives that enter KEV after publication, with the CVEs already in KEV at publication removed from the weekly lists | Test period, all weeks pooled | Ranking (CVSS, model) and test year; bootstrap interval over weeks | K1b decides H1: above the CVSS ranking; figure fixed once the baseline is measured |
| **K2 Patching load at 80% recall** (H1) | Smallest share of CVEs that must be flagged as urgent, ranking by score, to catch 80% of the positives. | Test period | Ranking (CVSS, model) | Well below the CVSS ranking. For scale, 20 CVEs a week is about 2% of the CVEs published |
| **K3 Precision@20** | Positives inside the weekly top 20, divided by 20 times the number of weeks; false alarms per list are 20 minus the hits. | Weekly list, pooled | Ranking (CVSS, model) | Above the CVSS ranking. Ceiling of about 13%, because there are only about 2.6 positives a week |
| **K4 PR-AUC** | Area under the precision-recall curve (average precision) over all CVEs of the period. | CVE | Model and test year | Above the CVSS ranking; chance level is the positive rate, 0.31% |
| **K5 Yearly stability** (H4) | (Pooled recall@20 in cross-validation − pooled recall@20 in the next year) / pooled recall@20 in cross-validation. | Test year | Test year | Below 20% |

K1 and K3 pull in opposite directions through the list size: a longer list raises recall and lowers precision, and K2 shows the extreme case where almost nothing is missed. The lead's real constraint is the 20-CVE capacity, so K1 is the main KPI, K3 shows what it costs in wasted effort, K2 translates the gap to the CVSS ordering into extra patching work, and K4 allows comparing models without choosing a list size. The 219 positives that were already in KEV at publication count only in K1a; K2 to K5 use the same CVEs as K1b, because the lead already knows those 219 from KEV and a model is not needed to find them. Numeric targets are set in the modelling notebook, once the CVSS baseline has been measured on the test period.

## 3. Solution design

### 3.1 Solution type

The main solution is an **analytical engine**, with a **management dashboard** as its output layer. The engine scores every newly published CVE and produces the list that the vulnerability management lead reviews each Monday; the dashboard shows that list and tracks the KPIs of section 2.4.

- **Inputs:** the CVEs published in the previous week (NVD), their KEV status (CISA) and, if the dated snapshots remove the leakage, their EPSS score (FIRST). A configuration file lists the vendors and products of the company's stack. Only fields known at the prediction moment are used; that moment is fixed in the modelling notebook (see the leakage issues in section 1).
- **Logic:** a model trained on the whole catalogue, with a time-based split, gives each CVE a score for how likely it is to enter KEV within 90 days. The CVEs are then filtered with the stack configuration and ranked by score. The CVSS-only ranking is kept as the reference. The model is built in the modelling notebook; here it is only a sketch.
- **Outputs:** (1) a weekly list of the 20 highest-ranked CVEs for the urgent patching queue; (2) a dashboard with that list and the KPIs K1 to K5 for both rankings. Labels arrive 90 days late, so the KPIs are computed on CVEs published at least 90 days ago.

A plain dashboard would show the data but would not rank the CVEs, which is the decision the lead takes. A decision support tool with a what-if layer (changing *k* or the vendor filter) was left out to keep the scope realistic for three deliverables.

### 3.2 Architecture

The path from the open data to the lead's screen has six layers. The stack configuration file enters at the engine, where the list is filtered to the company's software.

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
| Source | Publishes the CVE records (NVD), the exploited catalogue (KEV) and the exploitation scores (EPSS); dated EPSS snapshots are used if they exist | NVD CVE API 2.0, KEV JSON, EPSS CSV | NVD and EPSS daily, KEV when CISA adds entries |
| Ingestion | Downloads the three sources, resumable, and writes a manifest with date, version and hash; full download for the history, incremental (CVEs modified since the last run) for the weekly refresh | `download_data.py`, `manifest.json` | History once; weekly, on Monday |
| Cleaning & quality | Excludes rejected CVEs, unifies CVSS versions, derives the target and the features; stops the run if the consistency check fails | `kevlar` package (importable, also used by the saved model), `check_data.py` | At every ingestion |
| Data model | One row per CVE with dates, dimensions, measures and target; a bridge table CVE-vendor-product from the NVD configurations | Parquet, pandas | At every cleaning |
| Analytics / engine | Scores each CVE with the model, filters by the stack configuration, ranks, and computes the CVSS-only ranking and the KPIs K1 to K5 | scikit-learn pipeline in `project/model.joblib`, weekly batch script | Weekly; model retrained as H4 decides |
| Dashboard | Shows the top 20 list and the KPIs of both rankings in one page the lead opens on Monday | Static HTML generated with plotly | Weekly, after the engine |

**Refresh and retraining.** The whole chain runs as one manual batch every Monday morning, before the lead reviews the list; nothing runs in the background. The model is retrained according to H4: once a year if the relative drop in recall@20 is below 20%, and every quarter, with week-by-week monitoring of recall@20, if it is not.

**Ownership.**

| Who | Owns |
|---|---|
| Vulnerability management lead | The weekly list and the list size *k*; decides what enters the urgent queue |
| Security team | The pipeline, the model and its retraining, and the stack configuration file, kept up to date from the company's inventory |

**Where code and data live.** Code, notebooks, the saved model and the processed parquet are in the repository `foxploit/kevlar`, under `project/`. The raw downloads in `project/data/raw/` are ignored by git and rebuilt with `download_data.py`. The processed parquet and `project/model.joblib` are committed if each is under 50 MB, so that the notebooks run without downloading 232 MB. The `kevlar` package keeps cleaning and feature code in importable modules, because a pipeline saved with classes defined inside a notebook cannot be loaded by the batch script.

**If a source changes format.** The consistency check fails, the batch stops without producing a list and the security team is warned. The previous list stays marked with its date, so the lead never reads an outdated list as a current one.

**Main risks.**

| Risk | Effect | Mitigation |
|---|---|---|
| NVD analyses CVEs late, so CVSS and CWE are empty when the list is built | The model scores CVEs with missing features and ranks them worse | The prediction moment is set in the modelling notebook by measuring how many fields are filled at each delay; missing values are handled inside the pipeline and reported on the dashboard |
| Labels arrive 90 days late and some fields leak information from the future | Optimistic metrics that do not hold in use | Time-based split, features limited to those known at the prediction moment, KPIs computed only on CVEs published at least 90 days ago, dated EPSS snapshots or EPSS excluded |
| The model drifts: volume multiplied by 2.4 in 2026 and attackers change targets | Recall@20 falls without anyone noticing | K5 yearly stability, retraining as H4 decides, and recall@20 tracked on the dashboard |
| The lead trusts the list too much | A CVE outside the top 20 is read as safe and an exploited one is left unpatched | The dashboard states the recall@20 of the model, and the list is presented as support for the analyst's judgement, with CVSS shown next to each CVE |

## 4. Self-check

Each row places the brief at the highest level it reaches and points to the evidence. Where Distinction is not reached, the gap is stated.

| Criterion | Level | Evidence | Gap to the next level |
|---|---|---|---|
| Dataset | Distinction | Eligible open dataset with a complete card and licences cited for the three sources (section 1). Quality issues are quantified (imbalance, missing values, leakage, volume shift) and a second source (EPSS) is already joined with KEV and NVD. The limits of the data and their effect on the decision are stated: leakage and the volume shift, and the coverage bias of KEV (a catalogue of exploitation that has been observed and reported, not of all exploitation), which affects how far the list can be trusted for software less present in CISA's environment | None for the criterion. One thing is not measured yet: the size of the KEV bias by vendor, which needs the vendors extracted in the modelling deliverable |
| Problem framing | Merit | Organisation, department and stakeholder described (2.1). The decision, its constraints and the alternatives to a data solution, measured on the window, are explicit (2.2) | Distinction asks to place the problem in the organisation's strategy and to say who else is affected. The infrastructure teams, who receive the urgent queue, are mentioned but their workload is not analysed |
| Hypotheses and KPIs | Merit, close to Distinction | Four hypotheses with metric, test and consequence either way (2.3), prioritised by value. Five KPIs tied to the hypotheses, with formula, grain and comparison dimension; the trade-off between K1 and K3 is explained (2.4) | Numeric targets are not set yet: they depend on the CVSS baseline on the test period and are fixed in the modelling notebook |
| Solution and architecture | Merit | Solution type chosen against alternatives (3.1). Inputs, logic and outputs are concrete; all layers, refresh, ownership, storage, format changes and four risks with mitigations are stated (3.2) | Distinction asks for the design to be justified against alternatives layer by layer and for privacy, legal and ethical implications. Licences and the absence of personal data are stated (1, 2.2), but the choices of dashboard and storage are not compared with alternatives |
| Communication | Merit, close to Distinction | Structured document with a short executive summary at the top, a dataset card, an architecture diagram, sources cited in APA and the NVD notice. The text is written for a stakeholder without a data background, and every number comes from the measured data of section 1 | The summary is four lines, not a full page a manager could act on alone. The brief is still above 1,500 words; it is trimmed in the adaptation branch |

**Open points carried to the modelling notebook:** the prediction moment, the use of EPSS (dated snapshots or excluded), and the extraction of vendor and product from the NVD configurations.

## 5. References

- National Institute of Standards and Technology. (2026). *National Vulnerability Database, CVE API 2.0* [Data set]. https://nvd.nist.gov/developers/vulnerabilities
- Cybersecurity and Infrastructure Security Agency. (2026). *Known Exploited Vulnerabilities Catalog* [Data set]. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Forum of Incident Response and Security Teams. (2026). *Exploit Prediction Scoring System (EPSS)* [Data set]. https://www.first.org/epss/

This product uses data from the NVD API but is not endorsed or certified by the NVD.
