# DFA-AOKGE - Secure Digital-Forensic Storage (local-storage edition, 2025)

Python implementation of **DFA-AOKGE**: *Digital Forensic Architecture using
Authentication with Optimal Key Generation based Encryption*, from

> A. M. Alashjaee and F. Alqahtani, "Improving Digital Forensic Security: A
> Secure Storage Model With Authentication and Optimal Key Generation Based
> Encryption", *IEEE Access*, vol. 12, pp. 29738-29747, 2024.
> doi:10.1109/ACCESS.2024.3369604

The paper stores encrypted evidence in an IaaS cloud; this project keeps the
same architecture but uses **local storage** (a ledger file and simulated
peer directories), so it runs completely offline on one machine.

| Paper component | What this project implements |
|---|---|
| **Authentication** - Secure Block Verification Mechanism (SBVM) | registration with ID / password / Secret Code / secret circle origin; time-stamped circle-equation proof; replay protection; lockout; HMAC sealing of every ledger block |
| **Optimal Key Generation** - Enhanced Equilibrium Optimizer (EEO) | full EO update rule (Eqs. 1-8) plus Levy-flight initialisation and reinforced exploration with tournament selection (Eqs. 9-12); maximises a key-quality fitness; HKDF expansion |
| **Encryption** - Multikey Homomorphic Encryption (MHE) | multikey additively-homomorphic scheme with the MKHE interface (Setup / KeyGen / Enc / Dec / Eval); data keys wrapped under *all* custodians; homomorphic case audits; hybrid AES-256-GCM for bulk evidence |
| **Blockchain-distributed storage** | hash-chained ledger with proof of work and SBVM seals; ciphertext shards replicated over local peers; Merkle roots; immutable chain of custody |

## Project facts

* **Year:** 2025  **Team:** 3 members (see [docs/TEAM_PLAN.md](docs/TEAM_PLAN.md))
* **Language:** Python 3.10+ (tested on 3.14)  **Storage:** local file system only
* **Dependencies:** `numpy`, `cryptography`, `tabulate` (+ `flask` for the dashboard, `matplotlib` for charts, `pytest` for tests)

## Repository layout

```
dfa_aokge/
  eeo.py          Enhanced Equilibrium Optimizer
  keygen.py       optimal key generation (fitness + HKDF)
  sbvm.py         SBVM authentication server, credentials, block seals
  mhe.py          multikey homomorphic encryption
  blockchain.py   ledger, Merkle tree, peer network (local shards)
  storage.py      DFAAOKGE facade: store / verify / retrieve / audit / custody
  forensics.py    evidence collection (directory -> signed tar package)
  benchmark.py    RT, EIT, EVT, KGT, ET, DT measurements
  cli.py          command line interface (python -m dfa_aokge ...)
  demo.py         guided end-to-end demonstration
  webapp.py       local web dashboard (python -m dfa_aokge serve)
scripts/          eeo_study.py - EEO vs EO vs random-search comparison
tests/            pytest suite (26 tests)
docs/             ARCHITECTURE.md (paper -> code mapping, threat model), TEAM_PLAN.md
results/          benchmark CSV / chart, EEO study chart, demo transcript
```

## Installation

```powershell
pip install -r requirements.txt
```

## Quick start - guided demo

```powershell
python -m dfa_aokge demo
```

The demo registers an investigator and an auditor, shows an SBVM login (and
the rejection of a wrong password and of a replayed request), enrols three
custodians with MHE keys, collects a directory as an evidence package,
stores it (EEO key -> AES-GCM -> peer shards -> MHE wrap -> ledger block),
verifies it without any key, proves that retrieval fails with 2 of 3
custodian keys and succeeds with all 3, runs a homomorphic audit, tampers
with a peer shard and with the ledger file to show detection and
self-healing, and prints the chain of custody.  A transcript is in
[results/demo_output.txt](results/demo_output.txt).

## Web dashboard

```powershell
python -m dfa_aokge --root C:\dfa_store serve
```

Opens a local dashboard at http://127.0.0.1:5000 with the whole pipeline:
register (credential download), SBVM login by pasting or uploading the
credential file, custodian enrolment, evidence upload, verification report,
joint-custodian retrieval (untick a custodian to see the multikey property
refuse the download), homomorphic case audit, ledger view and chain of
custody.  The dashboard and the CLI must not write to the same store at the
same time: the ledger is loaded once per process.

## Command line usage

```powershell
python -m dfa_aokge init
python -m dfa_aokge register --user alice --role investigator --out credentials/alice.json
python -m dfa_aokge enroll-custodian --party investigator
python -m dfa_aokge enroll-custodian --party auditor
python -m dfa_aokge collect --source C:\case\laptop --out evidence\laptop.tar --collector alice
python -m dfa_aokge store --cred credentials/alice.json --file evidence\laptop.tar --case CASE-17 --custodians investigator,auditor
python -m dfa_aokge verify --evidence <id>
python -m dfa_aokge retrieve --cred credentials/alice.json --evidence <id> --custodians investigator,auditor --out recovered.tar
python -m dfa_aokge audit --case CASE-17 --custodians investigator,auditor
python -m dfa_aokge custody --evidence <id>
python -m dfa_aokge ledger
python -m dfa_aokge benchmark --users 10,20,30,40,50
```

Passwords are prompted when `--password` is omitted.  `--root` selects the
storage directory (default `./storage`), `--peers` / `--replication` size the
local peer network and `--mhe-bits 1536` selects the faster MHE group.  If
the project lives in a OneDrive-synced folder, point `--root` at a plain local
directory such as `C:\dfa_store`: sync clients briefly lock files, which slows
the ledger writes down.

## Library usage

```python
from dfa_aokge import DFAAOKGE

model = DFAAOKGE("storage", n_peers=4, replication=2)
cred = model.register_user("alice", "Alice#2025", role="investigator")
for party in ("investigator", "auditor"):
    model.enroll_custodian(party)

session = model.login(cred, "Alice#2025")                       # SBVM
receipt = model.store_evidence(session, "disk.img", "CASE-17", ["investigator", "auditor"])
report = model.verify_evidence(receipt.evidence_id, session)    # no keys needed
keys = model.load_custodian_keys(["investigator", "auditor"])    # every custodian
result = model.retrieve_evidence(session, receipt.evidence_id, keys, out_path="disk.recovered.img")
totals = model.homomorphic_audit("CASE-17", keys)                # computed on ciphertexts
trail = model.custody_trail(receipt.evidence_id)
```

## How the pieces work

**SBVM authentication.**  At registration the server creates a Secret Code
`SC`, a secret circle origin `(Ox, Oy)` and radius `R` for the user and
returns them as the credential; the password is stored as a scrypt hash and
the long-term user key `SK` is produced by the optimiser.  To log in the client
sends `ID`, `PW`, a millisecond time stamp `TS` and the point
`(Ax, By)` obtained from `t = H(SC || ID || TS)` through the rational
parametrisation of the circle `(Ax-Ox)^2 + (By-Oy)^2 = R^2 (mod p)`.  The
server checks the password, the time window, that `TS` is strictly newer than
the last accepted one, that the point lies on the circle and that it equals
the point recomputed from the stored `SC`.  Five failures lock the account.

**EEO key generation.**  `eeo.EEO` is a generic maximiser.  `keygen` scores a
32-byte candidate by byte diversity, bit balance, longest run, serial
correlation and the SHA-256 avalanche under single-bit flips.  The best
particle is salted with `os.urandom` and expanded with HKDF, so the key is
statistically optimised *and* cryptographically random.

**MHE.**  Exponential-ElGamal in the 2048-bit RFC 3526 group.  A ciphertext
is `(c0, {T: c1})` where `T` is the set of key owners; adding ciphertexts
from different owners unions the sets, and decryption needs one share from
every owner in the union (`partial_decrypt` + `combine`).  The AES data key is
split into 16-bit limbs and wrapped this way, so **no single custodian can
decrypt evidence**.  Per-evidence sizes are also MHE-encrypted, which lets the
storage server compute case totals on ciphertexts.

**Ledger and peers.**  Each evidence block records plaintext / ciphertext
hashes, the Merkle root of the shards, the custodians and the hash of the
manifest; blocks are mined with a 12-bit proof of work and sealed with an
HMAC by the authentication server.  Shards are written to `replication`
peers; on retrieval a bad replica is detected by its hash and healed from a
good one.  Every STORE / VERIFY / RETRIEVE / RETRIEVE-DENIED event is a block,
giving a tamper-evident chain of custody.

## Tests

```powershell
python -m pytest tests -q
```

26 tests cover EEO convergence and Levy flights, key fitness ordering, the
circle parametrisation, every SBVM rejection path and lockout, MHE
correctness, multikey evaluation, joint decryption and key wrapping, Merkle
roots, shard healing, ledger tampering, the full store / verify / retrieve
pipeline, role checks, manifest and ledger tampering, homomorphic audits,
evidence collection, the CLI and the web dashboard.

## Benchmark

`python -m dfa_aokge benchmark` reproduces the paper's metrics per user
(averages, milliseconds) and writes `results/benchmark.csv` and
`results/benchmark.png`.  Run on the development laptop (64 KB evidence,
2048-bit MHE group, two custodians, EEO 12 particles x 15 iterations):

| users | RT | EIT | EVT | KGT | ET | DT |
|---|---|---|---|---|---|---|
| 10 | 136.85 | 244.88 | 95.76 | 289.72 | 264.39 | 304.95 |
| 20 | 145.22 | 118.98 | 105.68 | 299.39 | 277.63 | 320.92 |
| 30 | 136.41 | 152.85 | 101.42 | 265.62 | 264.23 | 299.08 |
| 40 | 70.62 | 50.32 | 70.93 | 148.45 | 133.12 | 151.16 |
| 50 | 68.69 | 74.86 | 67.34 | 136.63 | 140.57 | 145.74 |

RT = SBVM login, EIT = ledger block insertion, EVT = verification,
KGT = EEO key generation, ET = AES-GCM + MHE key wrap, DT = MHE unwrap +
AES-GCM.  Per-user cost is constant in the number of users; the 10-30 user
rows were measured while the test suite and demo ran on the same machine,
which roughly doubled them.  The paper reports, for DFA-AOKGE with 10 users,
RT 86.03, EIT 61.29, EVT 72.35, KGT 37.92, ET 22.66 and DT 37.94 ms.
Absolute values depend on hardware, the EEO budget (`keygen_pop`,
`keygen_iter`), the MHE group size and the proof-of-work difficulty, so
compare trends rather than raw numbers.

## EEO study (for the report)

```powershell
python scripts/eeo_study.py --runs 5 --iters 30 --pop 20
```

Compares the Enhanced Equilibrium Optimizer with the plain Equilibrium
Optimizer (no Levy initialisation, no reinforced exploration) and with
random search (best of the same number of `os.urandom` candidates) on the
key-quality fitness.  Output: `results/eeo_convergence.png`,
`results/eeo_study.csv`.  Observed on 5 runs:

| variant | mean final fitness | std | best |
|---|---|---|---|
| EEO | 0.9937 | 0.0025 | 0.9963 |
| EO | 0.9912 | 0.0039 | 0.9955 |
| random search | 0.9944 | 0.0010 | 0.9953 |

The enhancements clearly help over plain EO (higher mean, lower spread,
best single result), but with an equal evaluation budget random search is
just as good on average: the fitness of random 256-bit keys is already close
to the ceiling.  This is why the implementation treats the optimiser as a
statistical *quality filter* and still derives the final key with HKDF from
the optimised particle plus CSPRNG entropy, which is the honest reading of
the paper's "optimal key generation" claim.

## Security notes and limitations

* The MHE is *additively* homomorphic (exponential ElGamal with short
  exponents), not the lattice-based CKKS-style scheme cited in the paper; the
  interface and multikey semantics are the same but only additions and scalar
  multiplications are supported and messages are bounded (2^24 by default).
* The EEO improves the statistical profile of the key material; the security
  of the final key rests on the CSPRNG entropy mixed in before HKDF.
* Peers are directories on one machine and the ledger has a single writer;
  there is no network consensus.  Custodian secret keys are kept locally so a
  single machine can play every role in the demo.
* SBVM sends the password to the local server in the request dictionary (as
  in the paper's description); in a networked deployment this must run over
  TLS or be replaced with a PAKE.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full paper-to-code
mapping and threat model, and [docs/TEAM_PLAN.md](docs/TEAM_PLAN.md) for the
3-member work split.

## License

MIT
