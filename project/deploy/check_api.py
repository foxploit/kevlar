"""Proof for README section 4: the API gives the notebook's answers and refuses bad requests.
Run from this folder:  python check_api.py"""
import os
import secrets

os.environ["PROJECT_API_KEY"] = secrets.token_hex(16)  # throwaway key, never stored

import pandas as pd
from fastapi.testclient import TestClient

import api

client = TestClient(api.app)
KEY = {"X-API-Key": os.environ["PROJECT_API_KEY"]}

text = {"cve_id": str, "vendor": str, "cna_cwe_first": str, "cna_cvss_version": str}
reqs = pd.read_csv("sample_requests.csv", dtype=text)
expected = pd.read_csv("notebook_predictions.csv")
rows = reqs.astype(object).where(reqs.notna(), None).to_dict("records")
print("rows with a missing value:", sum(any(v is None for v in r.values()) for r in rows))

# 1) Same answers as the notebook, through the batch endpoint and the single one.
r = client.post("/predict/batch", json=rows, headers=KEY)
print("POST /predict/batch ->", r.status_code)
if r.status_code == 200:
    got = pd.DataFrame(r.json())
    assert (got["cve_id"] == expected["cve_id"]).all()
    assert (got["probability"] == expected["probability"]).all()
    assert (got["urgent_queue"] == expected["urgent_queue"]).all()
    print("API == notebook for", len(got), "rows")
    one = client.post("/predict", json=rows[0], headers=KEY).json()
    assert one["probability"] == expected.loc[0, "probability"]
    print("single call == notebook for the first row")
else:
    print(r.json())

# 2) Refusals.
good = rows[0]
cases = [
    ("no key", dict(json=good), 401),
    ("wrong key", dict(json=good, headers={"X-API-Key": "wrong"}), 401),
    ("score out of range", dict(json={**good, "cna_cvss_score": 15.0}, headers=KEY), 422),
    ("wrong type", dict(json={**good, "desc_len": "long"}, headers=KEY), 422),
    ("missing field", dict(json={k: v for k, v in good.items() if k != "vendor"}, headers=KEY), 422),
]
print(f"\n{'case':22} {'status':>6}  expected  answer")
for name, kwargs, want in cases:
    resp = client.post("/predict", **kwargs)
    detail = resp.json()["detail"]
    detail = detail if isinstance(detail, str) else detail[0]["msg"]
    print(f"{name:22} {resp.status_code:>6}  {want:>8}  {detail[:70]}")
    assert resp.status_code == want
print("all refusals as expected")
