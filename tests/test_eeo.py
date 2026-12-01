import numpy as np

from dfa_aokge.eeo import EEO, levy_flight
from dfa_aokge.keygen import OptimalKeyGenerator, key_fitness


def test_eeo_converges_on_sphere():
    # maximise -(x^2) => optimum at 0
    opt = EEO(lambda x: -float(np.sum(x ** 2)), dim=5, lower=-10, upper=10, pop_size=20, max_iter=60, seed=3)
    res = opt.optimize()
    assert res.best_fitness > -0.5
    assert all(abs(v) < 1 for v in res.best_position)
    assert res.history == sorted(res.history)  # monotone non-decreasing best


def test_levy_flight_is_heavy_tailed():
    rng = np.random.default_rng(0)
    steps = levy_flight(rng, 20000, 1.5)
    assert np.max(np.abs(steps)) > 20  # occasional very long jump
    assert np.median(np.abs(steps)) < 2


def test_key_fitness_orders_keys_sensibly():
    assert key_fitness(bytes(32)) < 0.5
    assert key_fitness(bytes(range(32))) < key_fitness(bytes.fromhex("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"))


def test_optimal_key_generator_beats_random_average():
    km = OptimalKeyGenerator(pop_size=10, max_iter=8, seed=7).generate()
    assert len(km.key) == 32
    assert km.fitness > 0.97
    assert km.history[-1] >= km.history[0]
    # two generations never produce the same key thanks to the entropy mix
    assert km.key != OptimalKeyGenerator(pop_size=10, max_iter=8, seed=7).generate().key
