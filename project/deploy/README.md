# Deployment of Kevlar: weekly urgent-CVE list

## 0. Summary

TODO (written last): who uses the model, through which route, how often, what it costs to run, the main limit.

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

## 6. Cloud and cost

TODO: one provider and service per route, a monthly estimate from the provider's pricing calculator with its assumptions, and at least two providers compared.

| Route | Provider and service | Assumptions | € per month |
|---|---|---|---|
| | | | |

## 7. The architecture, updated

TODO: the diagram of the brief redrawn with what now exists; real and planned parts marked.

## 8. Limits and what the stakeholder should know

TODO: when the answer must not be trusted, what happens if the service is down, what lesson 11 will have to monitor.

## 9. References

TODO: every source used, in APA format (dataset, documentation, pricing pages).
