"""
Optimal key generation with the Enhanced Equilibrium Optimizer.

The paper generates the secret keys with EEO.  Here a key candidate is a
vector of ``n`` byte values in [0, 255].  Its *fitness* measures statistical
quality of the candidate as cryptographic key material:

* byte diversity   - distinct byte values / n
* bit balance      - how close the ones-density is to 0.5
* longest run      - penalises long runs of identical bits
* serial corr.     - penalises correlation between successive bits
* avalanche        - the SHA-256 digest of the key should change ~50 % of its
                     bits when a single key bit is flipped

EEO maximises the weighted sum of these scores.  The winning particle is then
mixed with fresh CSPRNG entropy and expanded with HKDF, so the final key is
never weaker than an ``os.urandom`` key even if the optimiser were predictable
(the metaheuristic improves the *statistical profile* of the key, it is not a
substitute for a CSPRNG and the implementation is honest about that).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import List, Optional

import numpy as np

from .eeo import EEO
from .utils import hkdf, sha256


@dataclass
class KeyMaterial:
    key: bytes
    fitness: float
    raw_particle: bytes
    history: List[float] = field(default_factory=list)
    evaluations: int = 0
    elapsed_ms: float = 0.0

    def hex(self) -> str:
        return self.key.hex()


def _bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def key_fitness(candidate: bytes, avalanche_trials: int = 8, rng: Optional[np.random.Generator] = None) -> float:
    """Return a fitness in [0, 1] for a candidate key (higher is better)."""
    n = len(candidate)
    bits = _bits(candidate)
    nbits = bits.size

    # 1. byte diversity
    diversity = len(set(candidate)) / min(n, 256)

    # 2. bit balance
    ones = bits.mean()
    balance = 1.0 - 2.0 * abs(ones - 0.5)

    # 3. longest run of identical bits (ideal ~ log2(nbits) )
    changes = np.flatnonzero(np.diff(bits))
    run_lengths = np.diff(np.concatenate(([-1], changes, [nbits - 1])))
    longest = int(run_lengths.max())
    ideal_run = max(3, int(np.log2(nbits)) + 1)
    run_score = max(0.0, 1.0 - max(0, longest - ideal_run) / ideal_run)

    # 4. serial correlation between neighbouring bits
    x = bits.astype(float) - ones
    denom = float((x * x).sum()) or 1.0
    serial = abs(float((x[:-1] * x[1:]).sum()) / denom)
    serial_score = 1.0 - min(1.0, 2.0 * serial)

    # 5. avalanche of SHA-256 under single-bit flips
    rng = rng or np.random.default_rng(int.from_bytes(sha256(candidate)[:4], "big"))
    base = _bits(sha256(candidate))
    acc = 0.0
    for _ in range(avalanche_trials):
        pos = int(rng.integers(nbits))
        flipped = bytearray(candidate)
        flipped[pos // 8] ^= 1 << (7 - pos % 8)
        acc += np.count_nonzero(base != _bits(sha256(bytes(flipped)))) / 256.0
    avalanche = 1.0 - 2.0 * abs(acc / avalanche_trials - 0.5)

    weights = (0.25, 0.25, 0.15, 0.15, 0.20)
    scores = (diversity, balance, run_score, serial_score, avalanche)
    return float(sum(w * s for w, s in zip(weights, scores)))


class OptimalKeyGenerator:
    """Generates key material by maximising :func:`key_fitness` with EEO."""

    def __init__(self, key_bytes: int = 32, pop_size: int = 20, max_iter: int = 30,
                 seed: Optional[int] = None) -> None:
        self.key_bytes = key_bytes
        self.pop_size = pop_size
        self.max_iter = max_iter
        self.seed = seed

    @staticmethod
    def particle_to_bytes(p: np.ndarray) -> bytes:
        return bytes(int(v) & 0xFF for v in np.rint(p))

    def generate(self, context: bytes = b"DFA-AOKGE/key", mix_entropy: bool = True) -> KeyMaterial:
        start = time.perf_counter()
        opt = EEO(
            fitness=lambda p: key_fitness(self.particle_to_bytes(p)),
            dim=self.key_bytes, lower=0, upper=255,
            pop_size=self.pop_size, max_iter=self.max_iter,
            seed=self.seed, integer=True,
        )
        res = opt.optimize()
        particle = self.particle_to_bytes(res.best_position)
        ikm = particle + (os.urandom(32) if mix_entropy else b"")
        key = hkdf(ikm, self.key_bytes, info=context, salt=sha256(particle))
        return KeyMaterial(
            key=key, fitness=res.best_fitness, raw_particle=particle,
            history=res.history, evaluations=res.evaluations,
            elapsed_ms=(time.perf_counter() - start) * 1000.0,
        )
