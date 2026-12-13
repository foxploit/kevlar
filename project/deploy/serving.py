"""The one place a request becomes the model's input. Batch, API and app all import it.

Fill in the SETTINGS block below for your own model, then run, from this folder:

    python serving.py requests.csv answers.csv      # batch: score a whole file

`requests.csv` has one column per field of REQUEST. The answers file has the same rows plus
the answer column(s). See README.md for the API and the app.
"""

import json
import math
import sys
import warnings
from pathlib import Path

import joblib
import pandas as pd
import sklearn

HERE = Path(__file__).resolve().parent  # works from any working directory
PROJECT = HERE.parent  # your project/ folder

# ============================================================ SETTINGS
TASK = "classification"

# The request: every field the CALLER sends, and its type.
REQUEST = {
    "cve_id": str,  # identifies the CVE in the list; not a model input
    "vendor": str,  # CNA that published the CVE
    "desc_len": int,
    "cna_cvss_score": float,
    "cna_cvss_version": str,  # "3.1", "4.0", "none"...
    "cna_cwe_first": str,
    "cna_n_cwes": int,
    "n_refs_cna": int,
}

# `vendor` has thousands of values; the model accepts unseen ones (they score low).
ALLOWED = {}

# The caller sends every input: no lookup table.
KEYS = []

# Fields that may be empty: many CVEs have no CNA score and the model handles it.
OPTIONAL = ["cna_cvss_score"]

ANSWER = "urgent_queue"  # True = the CVE belongs in the week's urgent patching queue
UNIT = ""
THRESHOLD = None  # None = the one in model_card.json (20th-best score in a typical week)

API_KEY_ENV = "PROJECT_API_KEY"
# ============================================================ end of SETTINGS


def _check_settings():
    missing = [
        name
        for name, value in [("TASK", TASK), ("REQUEST", REQUEST), ("ANSWER", ANSWER)]
        if not value
    ]
    if missing:
        raise RuntimeError(
            f"serving.py: fill in {', '.join(missing)} in the SETTINGS block first"
        )
    if TASK not in ("regression", "classification"):
        raise RuntimeError(
            f"serving.py: TASK must be regression or classification, not {TASK!r}"
        )
    if not set(KEYS) <= set(REQUEST):
        raise RuntimeError(
            f"serving.py: every KEY must also be a REQUEST field: {KEYS}"
        )


_check_settings()

MODEL = joblib.load(
    PROJECT / "model.joblib"
)  # loading runs code: only load files you made
CARD = json.loads((HERE / "model_card.json").read_text())
INPUTS = CARD["inputs"]  # the raw columns the pipeline expects, in its own order
LOOKUP = pd.read_parquet(HERE / "lookup.parquet") if KEYS else None

if LOOKUP is not None and LOOKUP.duplicated(KEYS).any():
    raise RuntimeError(f"lookup.parquet must have one row per {KEYS}")
_known = set(REQUEST) | (set(LOOKUP.columns) if LOOKUP is not None else set())
if not set(INPUTS) <= _known:
    raise RuntimeError(
        "serving.py: these model inputs come neither from the request nor from the lookup "
        f"table: {sorted(set(INPUTS) - _known)}"
    )

if sklearn.__version__ != CARD["versions"]["scikit-learn"]:
    warnings.warn(
        f"model saved with scikit-learn {CARD['versions']['scikit-learn']}, loaded with "
        f"{sklearn.__version__}: check its predictions before trusting them",
        stacklevel=1,
    )


def choices(field):
    """The values a field may take, or None if any value of its type is fine."""
    if field in KEYS:
        return sorted(LOOKUP[field].unique().tolist()) if len(KEYS) == 1 else None
    return ALLOWED.get(field)


def prepare(requests: pd.DataFrame) -> pd.DataFrame:
    """Requests in, the model's input columns out. The only place the two meet."""
    rows = requests[list(REQUEST)].copy()
    for field, values in ALLOWED.items():
        bad = ~rows[field].isin(values)
        if bad.any():
            raise ValueError(
                f"unknown {field}: {sorted(rows.loc[bad, field].unique())}"
            )
    if KEYS:
        lookup = LOOKUP.drop(
            columns=[c for c in REQUEST if c not in KEYS], errors="ignore"
        )
        rows = rows.merge(
            lookup, on=KEYS, how="left", validate="many_to_one", indicator=True
        )
        unknown = rows["_merge"] == "left_only"
        if unknown.any():
            raise ValueError(
                f"no lookup row for: {rows.loc[unknown, KEYS].to_dict('records')}"
            )

    # Validation beyond types: refuse values the model was never meant to see.
    rows["cna_cvss_score"] = pd.to_numeric(rows["cna_cvss_score"])  # None -> NaN
    problems = []
    score = rows["cna_cvss_score"]
    if (score.notna() & ~score.between(0, 10)).any():
        problems.append("cna_cvss_score must be between 0 and 10")
    for col in ("desc_len", "cna_n_cwes", "n_refs_cna"):
        if (rows[col] < 0).any():
            problems.append(f"{col} must not be negative")
    if (~rows["cna_cvss_version"].astype(str).str.fullmatch(r"none|\d\.\d")).any():
        problems.append('cna_cvss_version must be "none" or look like "3.1"')
    if problems:
        raise ValueError("; ".join(problems))
    return rows[INPUTS]


def present(predicted):
    """The model's output in the stakeholder's terms: one value per row."""
    if TASK == "classification":
        threshold = THRESHOLD if THRESHOLD is not None else CARD.get("threshold") or 0.5
        return [bool(p >= threshold) for p in predicted]
    return [max(0, math.ceil(p)) for p in predicted]


def predict(requests: pd.DataFrame) -> pd.DataFrame:
    """`requests` has one column per REQUEST field. Returns them with the answer."""
    X = prepare(requests)
    out = requests[list(REQUEST)].copy()
    if TASK == "classification":
        classes = [str(c) for c in MODEL.classes_]
        positive = classes.index(CARD.get("positive") or classes[-1])
        proba = MODEL.predict_proba(X)[:, positive]
        out["probability"] = proba.round(3)
        out[ANSWER] = present(proba)
    else:
        out[ANSWER] = present(MODEL.predict(X))
    return out


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: python serving.py requests.csv answers.csv")
    text_fields = {name: str for name, kind in REQUEST.items() if kind is str}
    answers = predict(pd.read_csv(sys.argv[1], dtype=text_fields))
    answers.to_csv(sys.argv[2], index=False)
    print(f"{len(answers)} answers written to {sys.argv[2]} by {CARD['name']}")
