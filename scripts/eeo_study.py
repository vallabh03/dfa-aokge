"""
EEO study for the project report.

Compares three ways of producing 256-bit key material on the key-quality
fitness used by DFA-AOKGE:

* EEO   - Enhanced Equilibrium Optimizer (Levy init + reinforced exploration)
* EO    - plain Equilibrium Optimizer (uniform init, no reinforced exploration)
* RAND  - best of the same number of os.urandom candidates (random search)

Outputs results/eeo_convergence.png and results/eeo_study.csv.

    python scripts/eeo_study.py [--runs 5] [--iters 30] [--pop 20]
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dfa_aokge.eeo import EEO  # noqa: E402
from dfa_aokge.keygen import OptimalKeyGenerator, key_fitness  # noqa: E402

to_bytes = OptimalKeyGenerator.particle_to_bytes


def run_variant(name: str, seed: int, pop: int, iters: int):
    if name == "EEO":
        opt = EEO(lambda p: key_fitness(to_bytes(p)), 32, 0, 255, pop_size=pop, max_iter=iters, seed=seed, integer=True)
    elif name == "EO":
        opt = EEO(lambda p: key_fitness(to_bytes(p)), 32, 0, 255, pop_size=pop, max_iter=iters, seed=seed,
                  integer=True, levy_scale=0.0, exploration_rate=0.0)
    else:
        raise ValueError(name)
    t0 = time.perf_counter()
    res = opt.optimize()
    return res.history, res.best_fitness, (time.perf_counter() - t0) * 1000, res.evaluations


def random_search(evaluations: int, iters: int, rng: np.random.Generator):
    """Best-so-far curve of random keys, same evaluation budget, per 'iteration'."""
    per_iter = max(1, evaluations // iters)
    best, hist = 0.0, []
    t0 = time.perf_counter()
    for _ in range(iters):
        for _ in range(per_iter):
            best = max(best, key_fitness(rng.bytes(32)))
        hist.append(best)
    return hist, best, (time.perf_counter() - t0) * 1000


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--iters", type=int, default=30)
    ap.add_argument("--pop", type=int, default=20)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results"))
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    curves = {"EEO": [], "EO": [], "RAND": []}
    finals = {"EEO": [], "EO": [], "RAND": []}
    times = {"EEO": [], "EO": [], "RAND": []}
    for run in range(args.runs):
        for name in ("EEO", "EO"):
            hist, best, ms, evals = run_variant(name, seed=run, pop=args.pop, iters=args.iters)
            curves[name].append(hist); finals[name].append(best); times[name].append(ms)
        hist, best, ms = random_search(evals, args.iters, np.random.default_rng(1000 + run))
        curves["RAND"].append(hist); finals["RAND"].append(best); times["RAND"].append(ms)
        print(f"run {run + 1}/{args.runs}: " + "  ".join(f"{n}={finals[n][-1]:.4f}" for n in curves))

    rows = []
    for name in curves:
        rows.append({"variant": name, "mean_final_fitness": round(float(np.mean(finals[name])), 5),
                     "std_final_fitness": round(float(np.std(finals[name])), 5),
                     "best_final_fitness": round(float(np.max(finals[name])), 5),
                     "mean_time_ms": round(float(np.mean(times[name])), 1)})
    with open(os.path.join(args.out, "eeo_study.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    print()
    for r in rows:
        print(f"{r['variant']:<5} mean {r['mean_final_fitness']:.5f} +- {r['std_final_fitness']:.5f}  best {r['best_final_fitness']:.5f}  {r['mean_time_ms']:.0f} ms")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.6))
    colors = {"EEO": "#2b5aa7", "EO": "#e08a1e", "RAND": "#7a7a7a"}
    x = np.arange(1, args.iters + 1)
    for name, runs in curves.items():
        arr = np.array(runs)
        mean, lo, hi = arr.mean(0), arr.min(0), arr.max(0)
        ax1.plot(x, mean, color=colors[name], label=f"{name} (mean of {args.runs})", lw=2)
        ax1.fill_between(x, lo, hi, color=colors[name], alpha=0.15)
    ax1.set_xlabel("iteration"); ax1.set_ylabel("best key fitness"); ax1.set_title("Convergence of key-quality fitness")
    ax1.grid(alpha=0.3); ax1.legend()
    ax2.boxplot([finals[n] for n in curves], tick_labels=list(curves))
    ax2.set_ylabel("final fitness"); ax2.set_title("Final fitness over runs"); ax2.grid(alpha=0.3)
    fig.suptitle(f"DFA-AOKGE optimal key generation: population {args.pop}, {args.iters} iterations, 32-byte keys")
    fig.tight_layout()
    fig.savefig(os.path.join(args.out, "eeo_convergence.png"), dpi=130)
    print(f"\nwritten {os.path.join(args.out, 'eeo_convergence.png')} and eeo_study.csv")


if __name__ == "__main__":
    main()
