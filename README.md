# Kevlar

![Kevlar banner](./utils/banner.png)

![Python](https://img.shields.io/badge/Python-3.14-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-teal?logo=fastapi&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-orange?logo=scikitlearn&logoColor=white)
![Status](https://img.shields.io/badge/Status-Deployed-brightgreen)
![License](https://img.shields.io/badge/License-MIT-blue)

Predicting which newly published CVEs are likely to be exploited in the wild, to help a security team decide which ones to patch first.

CVSS tells you how severe a vulnerability *could* be. It doesn't tell you how likely it is to actually get exploited. Kevlar predicts that second question — whether a CVE is likely to enter CISA's Known Exploited Vulnerabilities (KEV) catalog within 90 days of being published — using only information available **at the moment of publication**, so the prediction can run the same day a CVE goes live.

## Result, honestly reported

On a held-out test year the model does **not** beat the simple rule of ranking by CVSS score (recall@20: 0.0986 for the random forest vs 0.1843 for CVSS). This project treats that as the answer, not a failure to hide: the deployed service shows the model's score **alongside** CVSS rather than replacing it. Why it underperforms, where it's weakest (unseen publishers, MITRE-assigned CVEs), and what would need to change are covered in the evaluation notebook and the deployment report.

## Data

- **NVD** (CVE records and CVSS scores)
- **CISA KEV** (the ground-truth label: which CVEs got exploited)
- **FIRST EPSS** (exploitation-probability scores, used as a comparison baseline)

~208,000 CVEs from November 2021 to September 2026, with a strict time-based train/validation/test split and a 90-day gap to prevent leakage from the future into the past.

## Project structure

This was built as three sequential deliverables for a university module (Risk Analysis and System Testing), each one gated behind the previous:

| Deliverable | What it covers | Where |
|---|---|---|
| 1. Brief | Problem framing, hypotheses, KPIs, the organisation this is designed for | [`project-brief.md`](./project/project-brief.md) |
| 2. Model | Feature engineering, baseline and model comparison, validation | [`project-model.ipynb`](./project/project-model.ipynb) |
| 3. Evaluation & deployment | Final model selection, one honest test-set evaluation, interpretation, and a working deployment | [`project-evaluation.ipynb`](./project/project-evaluation.ipynb) + [`project/deploy/`](./project/deploy/) |

## Deployment

A random forest, served two ways today:

- **Batch** (`serving.py`) — scores a week's worth of new CVEs into a CSV, for a scheduled Monday review
- **API** (`api.py`, FastAPI) — scores one CVE at a time, for checking something between runs

Both share the same contract: 7 fields read directly from a CVE record at publication time, no lookup required. Full write-up — the serving contract, security model, cloud cost comparison, architecture, and known limits — is in [`project/deploy/README.md`](./project/deploy/README.md).

### Planned: web interface

The API and batch job above are the core, but they're not meant to be the end state. A web-based management app is planned for the coming weeks, so a vulnerability team can check which CVEs need patching without touching the command line: a dashboard of the current urgent queue, the model's score next to CVSS for each CVE, and a simple way to drill into one CVE's details. It will sit on top of the existing API rather than replace it.

## Stack

Python, scikit-learn, pandas, FastAPI, uvicorn. No GPU, no external services beyond the three data sources above — built to run on a laptop without draining the battery.

## License

MIT — see [LICENSE](./LICENSE).


## POSIBLE IMPROVEMENTS:

Implemented changes

Added SHA-256 verification of project/model.joblib against the checksum in project/deploy/model_card.json before loading the model.
Strengthened input validation in serving.py: required fields, numeric and finite values, whole-number counts, valid CVSS range, and a 500-row batch limit.
Applied strict request types in the API and included the model checksum in /health.
Added focused regression tests in project/deploy/test_kevlar.py.
Pinned deployment dependencies and updated the deployment README with test instructions and model-integrity details.
