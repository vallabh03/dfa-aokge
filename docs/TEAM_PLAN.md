# Team plan (3 members, 2025)

| Member | Owns | Files | Deliverables |
|---|---|---|---|
| Member 1 - Authentication & Verification | SBVM authentication server, credential model, block sealing, chain of custody | `dfa_aokge/sbvm.py`, custody parts of `storage.py`, `tests/test_sbvm.py` | registration/login flow, replay & lockout tests, custody report |
| Member 2 - Optimal Key Generation | Enhanced Equilibrium Optimizer, key fitness, key derivation, benchmark KGT | `dfa_aokge/eeo.py`, `dfa_aokge/keygen.py`, `tests/test_eeo.py` | convergence plots, comparison with random keys, parameter study (pop, iter, a1, a2) |
| Member 3 - Encryption & Storage | multikey homomorphic encryption, AES-GCM hybrid, peer shards, ledger, audit | `dfa_aokge/mhe.py`, `dfa_aokge/blockchain.py`, store/retrieve in `storage.py`, `tests/test_mhe.py`, `tests/test_blockchain.py` | MHE correctness proofs/tests, tamper demos, benchmark ET/DT/EIT/EVT |
| All | CLI, dashboard, demo, README, final report, presentation | `dfa_aokge/cli.py`, `dfa_aokge/webapp.py`, `dfa_aokge/demo.py`, `dfa_aokge/benchmark.py`, `scripts/eeo_study.py` | demo video, benchmark table, EEO study and charts |

## Suggested timeline (8 weeks)

1. Week 1 - read the paper, agree on interfaces (this repository's dataclasses).
2. Weeks 2-3 - each member implements and unit-tests their module.
3. Week 4 - integration through `DFAAOKGE`; end-to-end test green.
4. Week 5 - tamper scenarios, chain of custody, CLI polish.
5. Week 6 - benchmark runs, charts, parameter study for EEO.
6. Week 7 - report writing (architecture, threat model, results).
7. Week 8 - rehearsal of the demo (`python -m dfa_aokge demo`), submission.

## Possible extensions

* Replace peer directories with real processes communicating over sockets.
* Add OTP / e-mail factor to the SBVM login (mentioned as future work in the paper).
* Swap the additive MHE for a lattice-based library (e.g. OpenFHE bindings) behind the same `MHE` interface.
* Web dashboard (Flask) for the chain of custody.
