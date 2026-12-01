# DFA-AOKGE architecture (local-storage edition)

This document maps every element of the paper's Fig. 1 pipeline to the code.

```
                 +----------------------------------------------------------+
                 |                      dfa_aokge.storage.DFAAOKGE          |
                 |                                                          |
  user  ----->   |  sbvm.AuthenticationServer   (ID, PW, SC, circle, TS)    |
  (Credential)   |        |  session token + session key                    |
                 |        v                                                 |
  evidence --->  |  keygen.OptimalKeyGenerator  (EEO -> 256-bit DEK)        |
   file          |        |                                                 |
                 |        v                                                 |
                 |  AES-256-GCM(DEK, evidence, AAD=id|case|sha256)          |
                 |        |                       |                         |
                 |        v                       v                         |
                 |  blockchain.PeerNetwork   mhe.MHE.wrap_key(DEK, pks)     |
                 |  shards x replication     + MHE(size_kb), MHE(1)         |
                 |  Merkle root              (custodians' joint key)        |
                 |        \                      /                          |
                 |         v                    v                           |
                 |     evidence/<id>.json  (manifest)                       |
                 |              |                                           |
                 |              v                                           |
                 |  blockchain.Ledger  block{merkle, hashes, manifest hash} |
                 |     + PoW nonce + SBVM seal (HMAC by auth server)        |
                 |     + custody blocks: STORE / VERIFY / RETRIEVE          |
                 +----------------------------------------------------------+
```

## Paper section -> module

| Paper | Section | Module / class | Notes |
|---|---|---|---|
| User registration (ID, PW, SC, SK) | III-A | `sbvm.AuthenticationServer.register` | SK generated with the EEO key generator |
| EEO key generation (Eqs. 1-12) | III-B | `eeo.EEO`, `keygen.OptimalKeyGenerator` | Levy init, equilibrium pool, Eq. 3 update, reinforced exploration with tournament selection |
| SBVM authentication (Eq. 13) | III-C | `sbvm.SBVMClient`, `sbvm.AuthenticationServer.authenticate` | circle equation mod p, time stamp window, replay protection, lockout |
| Secure block verification | III-C | `AuthenticationServer.seal_block / verify_block`, `Ledger.verify_block` | HMAC seal on every block |
| MKHE (Setup, KeyGen, Enc, Dec, Eval) | III-D | `mhe.MHE` | multikey additive HE; reference sets grow by union; joint decryption |
| Blockchain evidence collection / storage | III-E | `blockchain.Ledger`, `blockchain.PeerNetwork`, `forensics.collect_directory` | local peers replace the IaaS cloud |
| RT, EIT, EVT, KGT, ET, DT | IV | `benchmark.run` | per-user averages, CSV + chart |
| (interfaces) | - | `cli.py`, `webapp.py`, `demo.py` | command line, Flask dashboard, guided demo |

## Sequence: store

1. `check_session` - the SBVM session must be live and the role allowed to store.
2. `OptimalKeyGenerator.generate` - EEO maximises the key-quality fitness, the
   best particle is mixed with CSPRNG entropy and expanded with HKDF (KGT).
3. `AESGCM.encrypt` - authenticated encryption, AAD binds evidence id, case and
   plaintext hash (ET).
4. `PeerNetwork.distribute` - 64 KB shards, each written to `replication`
   peers; SHA-256 of each shard is a Merkle leaf.
5. `MHE.wrap_key` - the DEK is split into 16-bit limbs, each encrypted under
   the custodians' joint public key.  `size_kb` and the constant `1` are also
   encrypted so that audits can be computed homomorphically.
6. Manifest written; `Ledger.append` mines a block holding the hashes, Merkle
   root and manifest hash, sealed by the authentication server (EIT).
7. A `STORE` custody block is appended.

## Sequence: retrieve

1. Session check.  2. `verify_evidence` (chain, block seal, manifest hash,
shard audit, Merkle root).  3. `PeerNetwork.collect` with self-healing from a
good replica.  4. `MHE.unwrap_key` - needs every custodian key (or each
custodian's `partial_decrypt` share).  5. `AESGCM.decrypt` (DT).  6. plaintext
hash compared with the ledger record.  7. `RETRIEVE` or `RETRIEVE-DENIED`
custody block.

## Threat model covered

| Threat | Defence |
|---|---|
| Password guessing / stolen password | scrypt hash + SC/circle proof + lockout |
| Replay of an authentication message | time window + strictly increasing TS per user |
| Forged ledger block | SBVM HMAC seal + hash chain + PoW |
| Edited evidence record / manifest | manifest hash on ledger, AES-GCM AAD |
| Corrupted or deleted shard on a peer | replica + Merkle leaf check + self-healing |
| Single insider decrypting evidence | multikey wrap: all custodians required |
| Server learning case statistics | audit totals computed on ciphertexts |

## Processes

`DFAAOKGE` loads the ledger and the user database once; the CLI, the
dashboard and library code are therefore meant to run one process at a time
against a given `--root`.  Running two writers concurrently would fork the
hash chain.

## Honest limitations

* The MHE is additively homomorphic (exponential ElGamal) rather than the
  lattice-based CKKS-style scheme cited by the paper; it has the same
  interface and multikey semantics but supports additions and scalar
  multiplications only, with a bounded message space.
* The EEO improves the statistical profile of key material; cryptographic
  strength still comes from mixing in `os.urandom` and HKDF.
* Peers are directories on one machine; there is no network consensus.  The
  ledger is a single-writer hash chain with light proof of work.
* Custodian secret keys are stored locally so one machine can play every
  role; in a deployment each custodian keeps its own key and contributes a
  decryption share.
