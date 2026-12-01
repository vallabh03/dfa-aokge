"""Command line interface:  python -m dfa_aokge <command> [options]"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from typing import List

from . import __version__
from .sbvm import AuthError, Credential
from .storage import DFAAOKGE, StorageError
from .utils import read_json, write_json


def _model(args: argparse.Namespace) -> DFAAOKGE:
    return DFAAOKGE(args.root, n_peers=args.peers, replication=args.replication, mhe_bits=args.mhe_bits)


def _password(args: argparse.Namespace) -> str:
    return args.password or getpass.getpass("Password: ")


def _login(model: DFAAOKGE, args: argparse.Namespace):
    cred = read_json(args.cred)
    if cred is None:
        raise StorageError(f"credential file not found: {args.cred}")
    return model.login(Credential.from_dict(cred), _password(args))


def _custodians(value: str) -> List[str]:
    return [c.strip() for c in value.split(",") if c.strip()]


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


# ----------------------------------------------------------------- commands
def cmd_init(args):
    model = _model(args)
    print(f"initialised DFA-AOKGE store at {model.root} ({args.peers} peers, replication {args.replication})")


def cmd_register(args):
    model = _model(args)
    cred = model.register_user(args.user, _password(args), args.role)
    out = args.out or os.path.join("credentials", f"{args.user}.cred.json")
    write_json(out, cred.to_dict())
    print(f"registered '{args.user}' as {args.role}; credential (ID, SC, origin, radius) written to {out}")
    print("keep this file private - it is needed together with the password to authenticate")


def cmd_login(args):
    model = _model(args)
    session = _login(model, args)
    print("SBVM authentication succeeded")
    _print(session.to_dict())


def cmd_enroll(args):
    model = _model(args)
    kp = model.enroll_custodian(args.party)
    print(f"custodian '{args.party}' enrolled; public key fingerprint {hex(kp.pk)[2:18]}...")


def cmd_store(args):
    model = _model(args)
    session = _login(model, args)
    rec = model.store_evidence(session, args.file, args.case, _custodians(args.custodians), args.description)
    print(f"evidence {rec.evidence_id} stored in block {rec.block_index} ({rec.shards} shards)")
    _print(rec.to_dict())


def cmd_retrieve(args):
    model = _model(args)
    session = _login(model, args)
    keys = model.load_custodian_keys(_custodians(args.custodians))
    res = model.retrieve_evidence(session, args.evidence, keys, out_path=args.out)
    print(f"evidence {res.evidence_id} ({res.filename}, {len(res.data)} bytes) decrypted; sha256={res.sha256}")
    if args.out:
        print(f"written to {args.out}")
    for n in res.notes:
        print("note:", n)
    _print({"timings_ms": res.timings_ms})


def cmd_verify(args):
    model = _model(args)
    session = _login(model, args) if args.cred else None
    rep = model.verify_evidence(args.evidence, session)
    print("VERIFIED" if rep.ok else "FAILED")
    _print(rep.to_dict())
    sys.exit(0 if rep.ok else 2)


def cmd_audit(args):
    model = _model(args)
    keys = model.load_custodian_keys(_custodians(args.custodians))
    _print(model.homomorphic_audit(args.case, keys))


def cmd_custody(args):
    model = _model(args)
    for ev in model.custody_trail(args.evidence):
        print(f"block {ev['block']:>4}  {ev['time']}  {ev['action']:<16} {ev['user']:<14} {ev['detail']}")


def cmd_list(args):
    model = _model(args)
    for m in model.list_evidence(args.case):
        print(f"{m['evidence_id']}  case={m['case_id']:<10} owner={m['owner']:<10} {m['filename']} ({m['size']} B) custodians={','.join(m['custodians'])}")


def cmd_ledger(args):
    model = _model(args)
    ok, problems = model.ledger.verify_chain()
    for b in model.ledger.blocks:
        summary = b.payload.get("evidence_id", b.payload.get("note", ""))
        print(f"#{b.index:<4} {b.kind:<9} {b.hash[:16]}...  prev={b.prev_hash[:10]}...  {b.payload.get('action', '')} {summary}")
    print("chain integrity:", "OK" if ok else "BROKEN")
    for p in problems:
        print("  -", p)


def cmd_collect(args):
    from .forensics import collect_directory
    man = collect_directory(args.source, args.out, collector=args.collector)
    print(f"collected {man['file_count']} files ({man['total_bytes']} bytes) into {man['package']}")
    print(f"package sha256 {man['package_sha256']}")


def cmd_benchmark(args):
    from .benchmark import format_table, run
    users = [int(u) for u in args.users.split(",")]
    print(f"running benchmark for users={users}, file={args.file_kb} KB, MHE group={args.mhe_bits} bits")
    rows = run(users, file_kb=args.file_kb, out_dir=args.out, mhe_bits=args.mhe_bits)
    print()
    print(format_table(rows))
    print(f"\nCSV and chart written to {os.path.abspath(args.out)}")


def cmd_serve(args):
    from .webapp import serve
    serve(args.root, host=args.host, port=args.port, mhe_bits=args.mhe_bits, n_peers=args.peers, replication=args.replication)


def cmd_demo(args):
    from .demo import run_demo
    run_demo(args.root, verbose=True)


# -------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dfa_aokge", description=f"DFA-AOKGE secure forensic storage v{__version__}")
    p.add_argument("--root", default="storage", help="local storage directory (default: ./storage)")
    p.add_argument("--peers", type=int, default=4, help="number of simulated storage peers")
    p.add_argument("--replication", type=int, default=2, help="replicas per shard")
    p.add_argument("--mhe-bits", type=int, default=2048, choices=[1536, 2048], help="MHE group size")
    sub = p.add_subparsers(dest="command", required=True)

    def auth_args(sp):
        sp.add_argument("--cred", required=True, help="credential json produced by 'register'")
        sp.add_argument("--password", help="password (prompted if omitted)")

    sp = sub.add_parser("init", help="create the local store"); sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("register", help="register a user with the authentication server")
    sp.add_argument("--user", required=True); sp.add_argument("--password")
    sp.add_argument("--role", default="investigator", choices=["investigator", "auditor", "admin"])
    sp.add_argument("--out", help="where to write the credential file"); sp.set_defaults(func=cmd_register)

    sp = sub.add_parser("login", help="SBVM authentication test"); auth_args(sp); sp.set_defaults(func=cmd_login)

    sp = sub.add_parser("enroll-custodian", help="create an MHE key pair for a custodian")
    sp.add_argument("--party", required=True); sp.set_defaults(func=cmd_enroll)

    sp = sub.add_parser("store", help="encrypt and store an evidence file"); auth_args(sp)
    sp.add_argument("--file", required=True); sp.add_argument("--case", required=True)
    sp.add_argument("--custodians", required=True, help="comma separated custodian ids")
    sp.add_argument("--description", default=""); sp.set_defaults(func=cmd_store)

    sp = sub.add_parser("retrieve", help="verify, jointly unwrap and decrypt evidence"); auth_args(sp)
    sp.add_argument("--evidence", required=True); sp.add_argument("--custodians", required=True)
    sp.add_argument("--out"); sp.set_defaults(func=cmd_retrieve)

    sp = sub.add_parser("verify", help="verify ledger, block seal, shards and Merkle root")
    sp.add_argument("--evidence", required=True); sp.add_argument("--cred"); sp.add_argument("--password")
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("audit", help="homomorphic case audit (totals computed on ciphertexts)")
    sp.add_argument("--case", required=True); sp.add_argument("--custodians", required=True); sp.set_defaults(func=cmd_audit)

    sp = sub.add_parser("custody", help="chain of custody for an evidence item")
    sp.add_argument("--evidence", required=True); sp.set_defaults(func=cmd_custody)

    sp = sub.add_parser("list", help="list stored evidence"); sp.add_argument("--case"); sp.set_defaults(func=cmd_list)
    sp = sub.add_parser("ledger", help="print and verify the ledger"); sp.set_defaults(func=cmd_ledger)

    sp = sub.add_parser("collect", help="package a directory as an evidence archive")
    sp.add_argument("--source", required=True); sp.add_argument("--out", required=True)
    sp.add_argument("--collector", default="unknown"); sp.set_defaults(func=cmd_collect)

    sp = sub.add_parser("benchmark", help="reproduce RT/EIT/EVT/KGT/ET/DT measurements")
    sp.add_argument("--users", default="10,20,30,40,50"); sp.add_argument("--file-kb", type=int, default=64)
    sp.add_argument("--out", default="results"); sp.set_defaults(func=cmd_benchmark)

    sp = sub.add_parser("demo", help="run the guided end-to-end demonstration"); sp.set_defaults(func=cmd_demo)

    sp = sub.add_parser("serve", help="start the local web dashboard (Flask)")
    sp.add_argument("--host", default="127.0.0.1"); sp.add_argument("--port", type=int, default=5000)
    sp.set_defaults(func=cmd_serve)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except (AuthError, StorageError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0
