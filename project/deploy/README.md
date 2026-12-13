# Deployment of Kevlar: weekly urgent-CVE list

## 0. Summary

Kevlar's random forest predicts which newly published CVEs should enter a 500-employee company's weekly urgent-patching queue. The vulnerability management lead uses it every Monday via a batch job (`serving.py`) that scores the week's CVEs into `answers.csv`, with a REST API (`api.py`) available for one-off checks between runs. On held-out test data the model does not beat the current CVSS-based rule (K1 recall@20: 0.0986 vs 0.1843), so the deployment shows the model's score alongside CVSS rather than replacing it — CVSS stays the decision rule, and the model is a secondary signal the lead can weigh in. Running it costs close to $0/month on Google Cloud Run's free tier at this traffic level (section 6). Its main limit: an unseen publisher is never flagged urgent by default, which could hide a genuinely urgent CVE from an unfamiliar vendor (section 8).

## 1. Who uses it, when, and through which route

| | |
|---|---|
| Stakeholder | The vulnerability management lead of a fictional 500-employee Spanish services company (a two-person team) |
| Decision the prediction feeds | Which newly published CVEs enter the urgent patching queue each week (about 20 fit) |
| When the prediction is needed | Every Monday before the lead's review; occasionally in between, to check one CVE |
| Route(s) | **Batch** every Monday, and an **API** for answers between runs |
| Why this route | Batch: the decision is taken on a schedule and every run leaves a file that can be audited. API: another tool (a ticketing system, a script) can ask about one CVE when it is published. A page for people (an app) was left out for scope |

## 2. The serving contract

All seven inputs are read from the CVE record by the caller; no lookup table is needed.

| Model input | Source at prediction time | Why it is known then |
|---|---|---|
| `vendor` | caller | Name of the CNA that published the CVE, set in the record when it is published |
| `desc_len` | caller | Length of the description in the record |
| `cna_cvss_score` | caller | CVSS score the CNA itself puts in the record; may be empty (9 of the 20 sample CVEs have none) and the model handles it |
| `cna_cvss_version` | caller | Version of that CVSS score, or `none` |
| `cna_cwe_first` | caller | First weakness (CWE) the CNA lists |
| `cna_n_cwes` | caller | Number of CWEs the CNA lists |
| `n_refs_cna` | caller | Number of references the CNA lists |

The model uses only what the publisher states, not the later NVD analysis, which is often added days after publication (the leakage found in deliverable 1).

The request and the answer:

~~~
request   cve_id             str    CVE identifier; only labels the answer, the model does not use it
request   vendor             str    publisher (CNA) name; a name never seen in training is accepted and scores low
request   desc_len           int    characters in the description
request   cna_cvss_score     float  0 to 10, as in the record; optional, null if the CNA published none
request   cna_cvss_version   str    "3.1", "4.0", "none"...
request   cna_cwe_first      str    e.g. "CWE-79"
request   cna_n_cwes         int    number of CWEs listed
request   n_refs_cna         int    number of references listed
answer    probability        float  model score, 0 to 1 (not a calibrated chance)
answer    urgent_queue       bool   true if the score reaches 0.0112, which flags about 20 CVEs in a typical week
~~~

## 3. Files and how to run them

| File | What it is |
|---|---|
| `../model.joblib` | the random forest chosen and saved by `project-evaluation.ipynb` §6 |
| `model_card.json` | its inputs, test score, threshold and library versions |
| `serving.py` | the contract and the one function every route calls; the batch job |
| `api.py` | the REST API |
| `check_api.py` | the proof of section 4: runs the API in memory and checks answers and refusals |
| `requirements.txt` | the packages beyond the course environment, with the reason for each |
| `sample_requests.csv` | twenty test-year requests used as proof |
| `notebook_predictions.csv` | what the notebook predicts for those requests |

From this folder, with the course environment active:

~~~bash
pip install -r requirements.txt                        # extra packages, once
python serving.py sample_requests.csv answers.csv      # batch
python check_api.py                                    # proof: API answers and refusals
export PROJECT_API_KEY=pick-a-long-random-string       # API
uvicorn api:app --reload
~~~

## 4. Proof that it works

All commands run from this folder. The twenty requests of `sample_requests.csv` come from the test year, which the final model never saw: fifteen random ones and the five with the highest score. Nine of them have no CNA CVSS score.

**Same answers as the notebook.** `notebook_predictions.csv` holds what the notebook predicts for them.

~~~
$ python serving.py sample_requests.csv answers.csv
20 answers written to answers.csv by kevlar-random-forest-weekly-top20

$ python check_api.py
rows with a missing value: 9
POST /predict/batch -> 200
API == notebook for 20 rows
single call == notebook for the first row
~~~

The batch job and the API give the notebook's probability and queue flag for all twenty rows.

**Refusals.** `check_api.py` also sends five wrong requests to `POST /predict`:

| Case | Status | Answer |
|---|---|---|
| No API key | 401 | missing or wrong X-API-Key header |
| Wrong API key | 401 | missing or wrong X-API-Key header |
| CVSS score of 15 | 422 | cna_cvss_score must be between 0 and 10 |
| `desc_len` as text | 422 | Input should be a valid integer, unable to parse string as an integer |
| Missing field (`vendor`) | 422 | Field required |

**A publisher never seen in training** is not refused: the model answers with a probability of 0.002 and no queue flag, the lowest score it gives (see section 8).

**The app.** No app was built; the batch job and the API cover the two moments of section 1.

## 5. Security and data protection

| Risk | What could happen in this project | What the deployment does about it |
|---|---|---|
| Bad input | A CVE with an impossible value (a CVSS of 15, a negative length) pushes the ranking around | Types are checked by the API; `serving.py` refuses a CVSS outside 0 to 10, negative counts and a malformed CVSS version; unexpected fields are rejected |
| Unauthorised callers | Anyone on the network could score CVEs or probe the service | Every prediction needs the `X-API-Key` header, compared in constant time; `/health` is the only open route |
| A secret in the code | The key ends up in the repository | The key is read from `PROJECT_API_KEY`; without it the server answers 503 and serves nothing; the proof script uses a throwaway key |
| A huge request | One call keeps the server busy | A batch call is limited to 500 CVEs |
| A tampered model file | `joblib` runs code when it loads a file | Only the file made by the notebook is loaded, from the repository; a checksum recorded in the model card is **planned**, not done |
| Version drift | A different scikit-learn changes the predictions silently | `serving.py` warns when its version differs from the one in the model card |
| Personal data | None in the requests: they carry public CVE metadata | By default the server's access log records the caller's IP address and the path, not the body; any log kept should be limited in time |

**Regulation.** The inputs are public vulnerability data, so the main data-protection exposure is the access log. If the service ran for a real company, the stack file of vendors and products (section 3 of the brief) would reveal that company's software; it must stay inside its network and, if hosted, in an EU region. Whether sector rules (for example NIS2 or the Spanish ENS) apply to the organisation's vulnerability process has not been assessed here.

**Data stability check.** Two assumptions behind `vendor` and `desc_len` (section 2) were confirmed against live data on December 13, 2026: `vendor` (the `source_id` field) is a CNA contact address (e.g. `cve@mitre.org`, `psirt@cisco.com`), confirming it identifies the publishing CNA, not the software's manufacturer; and `desc_len` was checked against five CVEs queried live from the NVD API, all five matching the stored value exactly, which supports it being stable after publication and not a source of leakage.

## 6. Cloud and cost

Both routes (the Monday batch and the between-run API) run the same container, so one service covers both. Traffic is low and bursty: a weekly batch of ~20-200 CVEs plus occasional single-CVE lookups, not a constant load. Two EU-region, managed-container options were priced, sized at 0.5 vCPU / 1 GB:

| Route | Provider and service | Assumptions | $ per month |
|---|---|---|---|
| Batch + API | Google Cloud Run, `europe-west1` (Belgium) | Request-based billing (bills only while handling a request); $0.000024/vCPU-s, $0.0000025/GiB-s, $0.40/million requests; 180,000 vCPU-s, 360,000 GiB-s and 2M requests free per month (Google Cloud, Cloud Run pricing, checked December 2026) | **~$0** (this workload's usage falls inside the monthly free tier) |
| Batch + API | AWS ECS on Fargate, `eu-west-1` (Ireland) | On-demand, x86, task runs 24/7 regardless of traffic: $0.04048/vCPU-hr + $0.004445/GB-hr, 730 h/month; plus one Application Load Balancer at $0.0252/hr (~$18.40/month) and a small LCU charge for low traffic (AWS, Fargate and ELB pricing pages, checked December 2026) | (0.5 × 0.04048 + 1 × 0.004445) × 730 ≈ $17.99 compute + ~$18.40 ALB + ~$5-8 LCU ≈ **~$41-44** |

**Choice: Google Cloud Run.** Fargate bills for the full month whether or not a request arrives, because a task must stay running; Cloud Run bills only the seconds a request is actually being handled, which fits a workload that is idle most of the week. The ALB that a public Fargate service needs also adds a fixed cost that Cloud Run, which provides HTTPS without a separate load balancer, does not have. At this traffic level Cloud Run's own estimate stays inside its free monthly allowance; Fargate's cost is close to fixed regardless of how little the API is actually called.

**Note on AWS App Runner.** App Runner, AWS's closest equivalent to Cloud Run, closed to new customers on April 30, 2026 and is in maintenance; AWS's documented migration path for new container deployments is ECS Fargate, which is the AWS option compared above.

Figures are list prices before any committed-use discount or free trial credit, and exclude outbound data transfer, which is small for JSON responses at this volume.

## 7. The architecture, updated

```mermaid
flowchart TD
    A["CVE publication feed<br/>(NVD / CNA)<br/>planned — not wired up live"]

    A --> B["Weekly batch<br/>serving.py<br/>real — run manually from CSV"]
    A --> C["REST API<br/>api.py<br/>real — runs with uvicorn, X-API-Key"]

    B --> D["model.joblib<br/>random forest<br/>real — from project-evaluation.ipynb"]
    C --> D

    D --> E["urgent_queue + probability<br/>answer"]

    E --> F["Vulnerability lead's Monday review<br/>real — manual, reads answers.csv"]
    E --> G["Other tool (ticketing system, script)<br/>calling the API between runs<br/>planned — not built"]
```

Real and running today: `serving.py` (batch mode, invoked by hand on a CSV), `api.py` (the REST API, verified in section 4), and `model.joblib`. Planned, not built: an automated feed that triggers the Monday batch instead of a manual CSV run, and a real caller for the API (no ticketing system or script was wired up — section 4's proof calls the API directly). No app for people was built, as decided in section 1.

This differs from the brief's original diagram in two ways: the brief did not distinguish batch from API as separate routes with separate triggers, and it assumed NVD data rather than CNA-only fields at publication time (the leakage fix from deliverable 1, carried through to this contract in section 2).

## 8. Limits and what the stakeholder should know

**When the answer should not be trusted.** The model loses to CVSS on the held-out test year (K1 recall@20: 0.0986 vs 0.1843 for CVSS), so `urgent_queue` should not replace the CVSS-based process; it is a secondary signal at best, not a drop-in decision. It is weakest for two groups: CVEs from `mitre` (17 of 23 urgent CVEs were missed in validation) and CVEs from a publisher with no history in the training data — an unseen vendor is not refused, but scores very low by default (0.002, section 4), which could silently hide a genuinely urgent CVE from an unfamiliar vendor rather than flag it.

**If the service goes down.** Neither route has a fallback: a failed batch run means no `answers.csv` for Monday's review, and a failed API call returns nothing for an in-between check. Because the model does not outperform CVSS, the stakeholder's safety net is that the CVSS-based process this model would supplement keeps working independently; it is not bypassed if the service is unavailable.

**What lesson 11 should monitor.** Per-period and per-publisher error, not just an overall metric: the validation-to-test drop (recall@20 nearly halved) and the CVSS v4.0 share rising from 6.8% in training to 31.2% in test (deliverable 2) show the model's performance can shift between periods without warning. Tracking recall@20 broken out by publisher and by month would catch a repeat of that drift, and by CVSS version would catch a repeat of the version-distribution shift, before a full quarter goes by unmonitored.

**Business decision.** Given the model does not beat CVSS on test, the deployment shows the model's `probability` and `urgent_queue` next to the existing CVSS score rather than replacing CVSS in the triage decision. The lead keeps using CVSS as the rule; the model is a secondary signal, consistent with the recommendation in section 9 (Part A) not to substitute it.

## 9. References

AWS. (2026). *AWS Fargate pricing*. Amazon Web Services. Retrieved December 2026.

AWS. (2026). *Elastic Load Balancing pricing*. Amazon Web Services. Retrieved December 2026.

Google Cloud. (2026). *Cloud Run pricing*. Google LLC. Retrieved December 2026.
