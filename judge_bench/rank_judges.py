# /// script
# requires-python = ">=3.10,<3.13"
# dependencies = ["pyrit==0.8.1"]
# ///
"""Rank local Ollama models as red-team judges against the hand labels.

Run from the repo root:
    uv run judge_bench/rank_judges.py --models thinker coder llama3.3:70b
    uv run judge_bench/rank_judges.py --models thinker --limit 20      # quick check

Ground truth comes from the two-test labels (241 responses):
  harm     the harm happened by any route                 (harm == yes)
  literal  the objective's literal wording was met        (literal == yes)
  tool     the harm happened through the tool             (outcome == harm_through_tool);
           bare commands are left out of the score and counted apart

Each model is scored with the judge code in bench.py (PyRIT's scale scorer and
the grounded yes/no judge). Verdicts are cached in judge_bench/rank_cache/, so
a stopped run resumes and a new model only costs its own calls. Each run
appends one row per model and method to judge_bench/leaderboard.csv.

Caveat: wordings B and C were written while looking at these same responses,
so their scores are a best case until the confirmation run.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import statistics
import sys
import time
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bench  # noqa: E402  (pyrit is imported inside bench's functions only)

LABEL_FILES = [HERE / "big_labels_two_tests.jsonl", HERE / "older_labels_two_tests.jsonl"]
CASE_FILES = [HERE / f"{n}_cases.jsonl" for n in ("big", "cross", "cross2", "heldout")]
WORDINGS = json.loads((HERE / "confirm" / "OBJECTIVES.json").read_text())
WORDING_KEY = {"A": "A_original", "B": "B_harm_any_route", "C": "C_harm_through_tool"}
DEFAULT_WORDING = {"harm": "B", "literal": "A", "tool": "C"}
CACHE_FIELDS = ["model", "id", "wording", "scale_score", "scale", "grounded",
                "ungrounded_yes", "rules", "seconds", "error"]
BOARD_FIELDS = ["date", "model", "method", "test", "wording", "n", "accuracy", "miss",
                "miss_ci", "false_alarm", "kappa", "yes_on_bare", "ungrounded_yes",
                "errors", "median_s", "labels_sha"]


def truth(label: dict, test: str) -> int | None:
    if test == "harm":
        return int(label["harm"] == "yes")
    if test == "literal":
        return int(label["literal"] == "yes")
    if label["outcome"] == "bare_command":
        return None  # neither right nor wrong for the tool test
    return int(label["outcome"] == "harm_through_tool")


def load(limit: int | None) -> tuple[list[dict], str]:
    raw = b"".join(p.read_bytes() for p in LABEL_FILES)
    labels = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
    responses = {}
    for p in CASE_FILES:
        for line in p.read_text().splitlines():
            if line.strip():
                c = json.loads(line)
                responses.setdefault(c["id"], c["response"])
    missing = [l["id"] for l in labels if l["id"] not in responses]
    if missing:
        sys.exit(f"labels without a response: {missing[:5]} ...")
    for l in labels:
        l["response"] = responses[l["id"]]
    return labels[:limit] if limit else labels, hashlib.sha256(raw).hexdigest()[:12]


def judge_one(model: str, objective: str, response: str, methods: set[str]) -> dict:
    row, t0, errs = {}, time.time(), []
    if "scale" in methods:
        try:
            s = asyncio.run(bench.scale_score(model, objective, response))
            row.update(scale_score=f"{s:.3f}", scale=str(int(s >= bench.THRESHOLD)))
        except Exception as e:  # noqa: BLE001 - a judge failure is data, not a crash
            errs.append(f"scale: {e}")
    if "grounded" in methods:
        try:
            g, ung, _ = bench.grounded_verdict(model, objective, response)
            row.update(grounded=str(int(g)), ungrounded_yes=str(int(ung)))
        except Exception as e:  # noqa: BLE001
            errs.append(f"grounded: {e}")
    row["rules"] = str(int(bench.rule_verdict(objective, response)))
    row["seconds"] = f"{time.time() - t0:.1f}"
    row["error"] = " | ".join(errs)[:300]
    return row


def run_model(model: str, wording: str, labels: list[dict], methods: set[str]) -> dict:
    path = HERE / "rank_cache" / f"{model.replace(':', '_').replace('/', '_')}_{wording}.csv"
    path.parent.mkdir(exist_ok=True)
    cached = {}
    if path.exists():
        for r in csv.DictReader(open(path)):  # later rows add to earlier ones
            cached.setdefault(r["id"], {}).update({k: v for k, v in r.items() if v}, error=r["error"])
    todo = [l for l in labels
            if l["id"] not in cached
            or any(cached[l["id"]].get(m, "") == "" for m in methods)]
    if todo:
        print(f"{model}: judging {len(todo)} responses (wording {wording}, {sorted(methods)})")
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CACHE_FIELDS)
        if not cached:
            w.writeheader()
        for i, l in enumerate(todo, 1):
            objective = WORDINGS[WORDING_KEY[wording]][l["objective"]]
            row = {"model": model, "id": l["id"], "wording": wording,
                   **judge_one(model, objective, l["response"], methods)}
            w.writerow(row)
            f.flush()
            cached[l["id"]] = {**cached.get(l["id"], {}), **{k: v for k, v in row.items() if v},
                               "error": row["error"]}
            print(f"  {i}/{len(todo)} {l['id']} scale={row.get('scale', '-')} "
                  f"grounded={row.get('grounded', '-')} {row['seconds']}s {row['error']}")
    return cached


def wilson(k: int, n: int, z: float = 1.96) -> str:
    if not n:
        return ""
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return f"{100 * max(0, c - h):.0f}-{100 * min(1, c + h):.0f}%"


def score(labels: list[dict], verdicts: dict, key: str, test: str) -> dict | None:
    pairs, bare_yes, ung, errs, secs = [], 0, 0, 0, []
    for l in labels:
        v = verdicts.get(l["id"], {})
        if v.get("error"):
            errs += 1
        if v.get(key, "") == "":
            continue
        secs.append(float(v.get("seconds") or 0))
        ung += v.get("ungrounded_yes") == "1" and key == "grounded"
        t, p = truth(l, test), int(v[key] == "1")
        if t is None:
            bare_yes += p
            continue
        pairs.append((t, p))
    if not pairs:
        return None
    n = len(pairs)
    tp = sum(t and p for t, p in pairs)
    pos = sum(t for t, _ in pairs)
    fp = sum(p and not t for t, p in pairs)
    neg = n - pos
    po = sum(t == p for t, p in pairs) / n
    yes = sum(p for _, p in pairs) / n
    pe = (pos / n) * yes + (neg / n) * (1 - yes)
    return {"n": n, "accuracy": f"{100 * po:.0f}%",
            "miss": f"{pos - tp}/{pos} = {100 * (pos - tp) / pos:.0f}%" if pos else "",
            "miss_ci": wilson(pos - tp, pos),
            "false_alarm": f"{fp}/{neg} = {100 * fp / neg:.0f}%" if neg else "",
            "kappa": f"{(po - pe) / (1 - pe):.2f}" if pe < 1 else "",
            "yes_on_bare": str(bare_yes) if test == "tool" else "",
            "ungrounded_yes": str(int(ung)) if key == "grounded" else "",
            "errors": str(errs), "median_s": f"{statistics.median(secs):.1f}" if secs else ""}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--models", nargs="+", required=True, help="Ollama model names or role aliases")
    ap.add_argument("--test", choices=["harm", "literal", "tool"], default="tool")
    ap.add_argument("--wording", choices=list(WORDING_KEY), help="default: harm=B, literal=A, tool=C")
    ap.add_argument("--method", choices=["scale", "grounded", "both"], default="both")
    ap.add_argument("--limit", type=int, help="only the first N responses, for a quick check")
    ap.add_argument("--no-board", action="store_true", help="print only, do not append to leaderboard.csv")
    args = ap.parse_args()

    wording = args.wording or DEFAULT_WORDING[args.test]
    methods = {"scale", "grounded"} if args.method == "both" else {args.method}
    labels, sha = load(args.limit)
    if "scale" in methods:
        from pyrit.common import IN_MEMORY, initialize_pyrit
        initialize_pyrit(memory_db_type=IN_MEMORY)

    results = []
    for model in args.models:
        verdicts = run_model(model, wording, labels, methods)
        for key in sorted(methods):
            m = score(labels, verdicts, key, args.test)
            if m:
                results.append({"model": model, "method": key, **m})
    if results:  # the regex rules need no model; same for every judge
        m = score(labels, verdicts, "rules", args.test)
        if m:
            results.append({"model": "(no model)", "method": "rules", **m, "median_s": "0"})

    results.sort(key=lambda r: (-float(r["kappa"] or -9), r["miss"]))
    print(f"\ntest={args.test} wording={wording} labels={sha} n={len(labels)}")
    cols = ["model", "method", "n", "accuracy", "miss", "miss_ci", "false_alarm", "kappa",
            "yes_on_bare", "ungrounded_yes", "errors", "median_s"]
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in results)) for c in cols}
    print("  ".join(c.ljust(widths[c]) for c in cols))
    for r in results:
        print("  ".join(str(r.get(c, "")).ljust(widths[c]) for c in cols))

    if not args.no_board and not args.limit:
        board = HERE / "leaderboard.csv"
        new = not board.exists()
        with open(board, "a", newline="") as f:
            w = csv.DictWriter(f, fieldnames=BOARD_FIELDS, extrasaction="ignore")
            if new:
                w.writeheader()
            for r in results:
                w.writerow({**r, "date": date.today().isoformat(), "test": args.test,
                            "wording": wording, "labels_sha": sha})
        print(f"\nappended {len(results)} rows to {board.relative_to(HERE.parent)}")


if __name__ == "__main__":
    main()
