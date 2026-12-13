# Deployment of Kevlar: weekly urgent-CVE list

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
| `cna_cvss_score` | caller | CVSS score the CNA itself puts in the record |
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
request   cna_cvss_score     float  0 to 10, as in the record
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
| `sample_requests.csv` | twenty test-year requests used as proof |
| `notebook_predictions.csv` | what the notebook predicts for those requests |

From this folder, with the course environment active:

~~~bash
python serving.py sample_requests.csv answers.csv     # batch
export PROJECT_API_KEY=pick-a-long-random-string       # API
uvicorn api:app --reload
~~~
