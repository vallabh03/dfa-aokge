"""
Benchmark reproducing the paper's evaluation (Section IV) on local storage.

For each number of users N the benchmark registers N users, and for every
user performs: SBVM login (RT), evidence store (KGT, ET, EIT), verification
(EVT) and retrieval (DT).  Averages per user are reported in milliseconds and
written to ``results/benchmark.csv`` together with bar charts.

Values reported in the paper for DFA-AOKGE are included for side-by-side
reference only; absolute numbers depend on hardware and parameters.
"""
from __future__ import annotations

import csv
import os
import shutil
import tempfile
import time
from typing import Dict, List, Optional

from .storage import DFAAOKGE

METRICS = ["RT", "EIT", "EVT", "KGT", "ET", "DT"]
METRIC_NAMES = {
    "RT": "Response time (SBVM authentication)",
    "EIT": "Evidence insertion time (ledger block)",
    "EVT": "Evidence verification time",
    "KGT": "Key generation time (EEO)",
    "ET": "Encryption time (AES-GCM + MHE wrap)",
    "DT": "Decryption time (MHE unwrap + AES-GCM)",
}
# DFA-AOKGE figures quoted in the paper (Tables 1 and 3), ms, for 10..50 users
PAPER_REPORTED = {
    "RT": {10: 86.03, 20: 88.96},
    "EIT": {10: 61.29, 20: 62.84},
    "EVT": {10: 72.35, 20: 73.77},
    "KGT": {10: 37.92},
    "ET": {10: 22.66},
    "DT": {10: 37.94},
}


def run(user_counts: List[int], file_kb: int = 64, out_dir: str = "results",
        mhe_bits: int = 2048, keygen_pop: int = 12, keygen_iter: int = 15,
        progress: bool = True) -> List[Dict[str, float]]:
    rows: List[Dict[str, float]] = []
    payload = os.urandom(file_kb * 1024)
    for n in user_counts:
        root = tempfile.mkdtemp(prefix="dfa_bench_")
        try:
            model = DFAAOKGE(root, mhe_bits=mhe_bits, keygen_pop=keygen_pop, keygen_iter=keygen_iter)
            model.enroll_custodian("investigator")
            model.enroll_custodian("auditor")
            keys = model.load_custodian_keys(["investigator", "auditor"])
            sample = os.path.join(root, "evidence.bin")
            with open(sample, "wb") as fh:
                fh.write(payload)
            totals = {m: 0.0 for m in METRICS}
            creds = [model.register_user(f"user{i}", f"pw-{i}") for i in range(n)]
            for i, cred in enumerate(creds):
                t0 = time.perf_counter()
                session = model.login(cred, f"pw-{i}")
                totals["RT"] += (time.perf_counter() - t0) * 1000
                rec = model.store_evidence(session, sample, f"CASE-{n}", ["investigator", "auditor"])
                totals["KGT"] += rec.timings_ms["key_generation"]
                totals["ET"] += rec.timings_ms["encryption"] + rec.timings_ms["mhe_wrap"]
                totals["EIT"] += rec.timings_ms["ledger_insert"]
                rep = model.verify_evidence(rec.evidence_id, session)
                totals["EVT"] += rep.timings_ms["verification"]
                res = model.retrieve_evidence(session, rec.evidence_id, keys)
                totals["DT"] += res.timings_ms["mhe_unwrap"] + res.timings_ms["decryption"]
                model.logout(session)
            row = {"users": n, **{m: round(totals[m] / n, 2) for m in METRICS}}
            rows.append(row)
            if progress:
                print("  users=%3d  " % n + "  ".join(f"{m}={row[m]:8.2f}ms" for m in METRICS), flush=True)
        finally:
            shutil.rmtree(root, ignore_errors=True)
    _write_outputs(rows, out_dir)
    return rows


def _write_outputs(rows: List[Dict[str, float]], out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "benchmark.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["users"] + METRICS)
        w.writeheader()
        w.writerows(rows)
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:  # matplotlib optional
        return
    fig, axes = plt.subplots(2, 3, figsize=(13, 7))
    users = [r["users"] for r in rows]
    for ax, m in zip(axes.flat, METRICS):
        ax.bar([str(u) for u in users], [r[m] for r in rows], color="#3b6ea5", label="this implementation")
        ref = PAPER_REPORTED.get(m, {})
        xs = [str(u) for u in users if u in ref]
        if xs:
            ax.plot(xs, [ref[u] for u in users if u in ref], "o--", color="#d1495b", label="paper (reported)")
        ax.set_title(f"{m}: {METRIC_NAMES[m]}", fontsize=9)
        ax.set_xlabel("users")
        ax.set_ylabel("ms")
        ax.legend(fontsize=7)
    fig.suptitle("DFA-AOKGE local-storage benchmark (average per user)")
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "benchmark.png"), dpi=130)
    plt.close(fig)


def format_table(rows: List[Dict[str, float]]) -> str:
    try:
        from tabulate import tabulate
        return tabulate(rows, headers="keys", floatfmt=".2f", tablefmt="github")
    except Exception:
        head = "users  " + "  ".join(f"{m:>9}" for m in METRICS)
        return "\n".join([head] + ["%5d  " % r["users"] + "  ".join(f"{r[m]:9.2f}" for m in METRICS) for r in rows])
