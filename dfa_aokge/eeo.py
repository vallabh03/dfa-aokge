"""
Enhanced Equilibrium Optimizer (EEO).

Implements the Equilibrium Optimizer (EO) of Faramarzi et al. as described in
Section III-B of the DFA-AOKGE paper (Eqs. 1-8) together with the two
enhancements that make it "Enhanced" (Eqs. 9-12):

1. Levy-flight initialisation of the population  (Eq. 9)
2. Reinforced exploration: a mutated candidate is built from the equilibrium
   candidate, a particle drawn by tournament selection from the *better* half
   of the population (Pr1) and one drawn from the *worse* half (Pr2):

       Pt_j = Peq_j + (Pr2_j - Pi_j) * x + (Pi_j - Pr1_j) * y          (Eq. 10)
       x = 0.05 + 0.95 * rand,   y = 0.9 + 0.1 * rand                  (Eq. 11-12)

   The mutated particle replaces the EO-updated particle when it is fitter
   (greedy selection), which keeps the algorithm monotone.

The optimiser is generic (maximises any ``fitness(np.ndarray) -> float``) and is
used by :mod:`dfa_aokge.keygen` to search for optimal key material.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Callable, List, Optional

import numpy as np


@dataclass
class EEOResult:
    best_position: np.ndarray
    best_fitness: float
    history: List[float] = field(default_factory=list)
    iterations: int = 0
    evaluations: int = 0


def levy_flight(rng: np.random.Generator, size, beta: float = 1.5) -> np.ndarray:
    """Mantegna's algorithm for Levy(beta) distributed steps."""
    num = math.gamma(1 + beta) * math.sin(math.pi * beta / 2)
    den = math.gamma((1 + beta) / 2) * beta * 2 ** ((beta - 1) / 2)
    sigma_u = (num / den) ** (1 / beta)
    u = rng.normal(0, sigma_u, size)
    v = rng.normal(0, 1, size)
    return u / (np.abs(v) ** (1 / beta))


class EEO:
    """Enhanced Equilibrium Optimizer (maximisation)."""

    def __init__(
        self,
        fitness: Callable[[np.ndarray], float],
        dim: int,
        lower: float | np.ndarray,
        upper: float | np.ndarray,
        pop_size: int = 30,
        max_iter: int = 100,
        a1: float = 2.0,
        a2: float = 1.0,
        gp: float = 0.5,
        levy_beta: float = 1.5,
        levy_scale: float = 0.05,
        exploration_rate: float = 1.0,
        seed: Optional[int] = None,
        integer: bool = False,
    ) -> None:
        self.fitness = fitness
        self.dim = dim
        self.lb = np.full(dim, lower, dtype=float) if np.isscalar(lower) else np.asarray(lower, dtype=float)
        self.ub = np.full(dim, upper, dtype=float) if np.isscalar(upper) else np.asarray(upper, dtype=float)
        self.pop_size = max(5, pop_size)
        self.max_iter = max(1, max_iter)
        self.a1 = a1
        self.a2 = a2
        self.gp = gp
        self.levy_beta = levy_beta
        self.levy_scale = levy_scale
        self.exploration_rate = exploration_rate
        self.integer = integer
        self.rng = np.random.default_rng(seed)
        self.evaluations = 0

    # ------------------------------------------------------------------ helpers
    def _clip(self, x: np.ndarray) -> np.ndarray:
        x = np.clip(x, self.lb, self.ub)
        if self.integer:
            x = np.rint(x)
        return x

    def _eval(self, x: np.ndarray) -> float:
        self.evaluations += 1
        return float(self.fitness(x))

    def _init_population(self) -> np.ndarray:
        """Eq. (9): P_i = Pmin + Levy(beta) * (Pmax - Pmin).

        The raw Levy step is heavy tailed and unbounded, so it is folded into
        the unit interval: a uniform draw gives full coverage of the search
        space and the Levy term adds the occasional long jump.
        """
        base = self.rng.random((self.pop_size, self.dim))
        lf = levy_flight(self.rng, (self.pop_size, self.dim), self.levy_beta)
        frac = np.mod(base + self.levy_scale * lf, 1.0)
        return self._clip(self.lb + frac * (self.ub - self.lb))

    def _tournament(self, idx_pool: np.ndarray, fit: np.ndarray, k: int = 2) -> int:
        cands = self.rng.choice(idx_pool, size=min(k, len(idx_pool)), replace=False)
        return int(cands[np.argmax(fit[cands])])

    # ------------------------------------------------------------------ main
    def optimize(self, callback: Optional[Callable[[int, float], None]] = None) -> EEOResult:
        pop = self._init_population()
        fit = np.array([self._eval(p) for p in pop])
        history: List[float] = []

        # Equilibrium pool  (Eq. 2): four best particles + their average
        def equilibrium_pool():
            order = np.argsort(-fit)[:4]
            eq = [pop[i].copy() for i in order]
            eq.append(np.mean(eq, axis=0))
            return eq, fit[order[0]], order[0]

        best_pos = pop[int(np.argmax(fit))].copy()
        best_fit = float(np.max(fit))

        for it in range(1, self.max_iter + 1):
            pool, _, _ = equilibrium_pool()
            # Eq. (5): time parameter
            t = (1 - it / self.max_iter) ** (self.a2 * it / self.max_iter)

            order = np.argsort(-fit)
            half = self.pop_size // 2
            better_idx, worse_idx = order[:half], order[half:]

            for i in range(self.pop_size):
                c_eq = pool[self.rng.integers(len(pool))]
                lam = self.rng.random(self.dim)
                r = self.rng.random(self.dim)
                # Eq. (4)/(6): exponential term F
                f = self.a1 * np.sign(r - 0.5) * (np.exp(-lam * t) - 1)
                # Eq. (8): generation-rate control parameter
                r1, r2 = self.rng.random(), self.rng.random()
                gcp = 0.5 * r1 if r2 >= self.gp else 0.0
                # Eq. (7): generation rate
                g0 = gcp * (c_eq - lam * pop[i])
                g = g0 * f
                # Eq. (3): concentration update (V = 1)
                new = c_eq + (pop[i] - c_eq) * f + (g / lam) * (1 - f)
                new = self._clip(new)
                new_fit = self._eval(new)

                # ---- Enhanced exploration (Eq. 10-12) ------------------------
                if self.rng.random() < self.exploration_rate:
                    pr1 = pop[self._tournament(better_idx, fit)]
                    pr2 = pop[self._tournament(worse_idx, fit)]
                    x = 0.05 + 0.95 * self.rng.random(self.dim)
                    y = 0.9 + 0.1 * self.rng.random(self.dim)
                    pt = c_eq + (pr2 - pop[i]) * x + (pop[i] - pr1) * y
                    pt = self._clip(pt)
                    pt_fit = self._eval(pt)
                    if pt_fit > new_fit:
                        new, new_fit = pt, pt_fit

                # greedy acceptance keeps the search monotone
                if new_fit >= fit[i]:
                    pop[i], fit[i] = new, new_fit

                if new_fit > best_fit:
                    best_fit, best_pos = new_fit, new.copy()

            history.append(best_fit)
            if callback:
                callback(it, best_fit)

        return EEOResult(best_position=best_pos, best_fitness=best_fit, history=history,
                         iterations=self.max_iter, evaluations=self.evaluations)
