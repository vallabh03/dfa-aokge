"""
Local web dashboard for DFA-AOKGE (Flask).

    python -m dfa_aokge serve            # http://127.0.0.1:5000

Everything runs in one process against the local store: SBVM login with a
credential file, evidence upload (store), verification, joint-custodian
retrieval, homomorphic case audit, ledger and chain-of-custody views.  The
dashboard is meant for demonstrations on a single machine.
"""
from __future__ import annotations

import io
import json
import os
import secrets
import tempfile
from typing import Any, Dict, Optional

from flask import (Flask, Response, abort, flash, redirect, render_template_string, request,
                   send_file, session as http_session, url_for)

from . import __version__
from .sbvm import AuthError, Credential, Session
from .storage import DFAAOKGE, StorageError

BASE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DFA-AOKGE {{ title }}</title>
<style>
:root{--bg:#f4f6f9;--card:#fff;--ink:#1d2433;--muted:#6b7280;--accent:#2b5aa7;--ok:#1a7f4b;--bad:#b42318;--line:#e2e6ee}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#14213d;color:#fff;padding:14px 28px;display:flex;gap:22px;align-items:center;flex-wrap:wrap}
header a{color:#cfe0ff;text-decoration:none;font-weight:500}header a:hover{color:#fff}
header .brand{font-weight:700;font-size:18px;color:#fff;margin-right:12px}header .who{margin-left:auto;color:#cfe0ff}
main{max-width:1100px;margin:26px auto;padding:0 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:20px 22px;margin-bottom:20px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
h1{font-size:22px;margin:0 0 14px}h2{font-size:17px;margin:0 0 12px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12.5px;text-transform:uppercase;letter-spacing:.03em}
code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px}
.flash{padding:10px 14px;border-radius:8px;margin-bottom:14px;border:1px solid}
.flash.ok{background:#e9f7ef;border-color:#b7e1c7;color:var(--ok)}.flash.bad{background:#fdecea;border-color:#f5c2c0;color:var(--bad)}
.flash.info{background:#eaf1fb;border-color:#c5d7f2;color:var(--accent)}
label{display:block;font-size:13px;color:var(--muted);margin:10px 0 4px}
input[type=text],input[type=password],textarea,select{width:100%;padding:8px 10px;border:1px solid #c9d1de;border-radius:7px;font:inherit}
textarea{min-height:110px;font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
button,.btn{display:inline-block;margin-top:12px;background:var(--accent);color:#fff;border:0;border-radius:7px;padding:9px 16px;font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
button.secondary,.btn.secondary{background:#e8edf5;color:var(--ink)}button.danger{background:var(--bad)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:20px}
.kv td:first-child{color:var(--muted);width:200px}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600}
.badge.ok{background:#e9f7ef;color:var(--ok)}.badge.bad{background:#fdecea;color:var(--bad)}.badge.grey{background:#eef1f6;color:var(--muted)}
.stat{font-size:26px;font-weight:700}.stat small{display:block;font-size:12.5px;color:var(--muted);font-weight:500}
.chk{display:inline-block;margin:6px 14px 0 0;font-size:14px;color:var(--ink)}
</style></head><body>
<header><span class="brand">DFA-AOKGE</span>
<a href="{{ url_for('index') }}">Dashboard</a><a href="{{ url_for('store') }}">Store evidence</a>
<a href="{{ url_for('ledger') }}">Ledger</a><a href="{{ url_for('audit') }}">Audit</a><a href="{{ url_for('register') }}">Register</a>
<span class="who">{% if user %}{{ user }} ({{ role }}) &middot; <a href="{{ url_for('logout') }}">log out</a>{% else %}<a href="{{ url_for('login') }}">SBVM login</a>{% endif %}</span></header>
<main>{% with msgs = get_flashed_messages(with_categories=true) %}{% for cat, m in msgs %}<div class="flash {{ cat }}">{{ m }}</div>{% endfor %}{% endwith %}
{{ body|safe }}</main></body></html>"""

PAGES: Dict[str, str] = {}

PAGES["index"] = """
<div class="grid">
<div class="card"><div class="stat">{{ evidence|length }}<small>evidence items</small></div></div>
<div class="card"><div class="stat">{{ blocks }}<small>ledger blocks &middot; chain {% if chain_ok %}<span class="badge ok">intact</span>{% else %}<span class="badge bad">broken</span>{% endif %}</small></div></div>
<div class="card"><div class="stat">{{ peers }}<small>storage peers &middot; replication {{ replication }}</small></div></div>
<div class="card"><div class="stat">{{ custodians|length }}<small>MHE custodians</small></div></div>
</div>
<div class="card"><h2>Evidence</h2>
{% if evidence %}<table><tr><th>id</th><th>case</th><th>file</th><th>size</th><th>owner</th><th>custodians</th><th></th></tr>
{% for m in evidence %}<tr><td class="mono">{{ m.evidence_id }}</td><td>{{ m.case_id }}</td><td>{{ m.filename }}</td><td>{{ m.size }} B</td><td>{{ m.owner }}</td>
<td>{{ m.custodians|join(', ') }}</td><td><a href="{{ url_for('evidence', evidence_id=m.evidence_id) }}">open</a></td></tr>{% endfor %}</table>
{% else %}<p>No evidence stored yet. <a href="{{ url_for('store') }}">Store the first item.</a></p>{% endif %}</div>
<div class="card"><h2>Custodians (multikey homomorphic encryption parties)</h2>
{% if custodians %}<table><tr><th>party</th><th>public key</th></tr>{% for p, pk in custodians.items() %}<tr><td>{{ p }}</td><td class="mono">{{ pk[:40] }}&hellip;</td></tr>{% endfor %}</table>{% endif %}
<form method="post" action="{{ url_for('enroll') }}"><label>Enrol a new custodian (EEO-seeded key pair)</label><input type="text" name="party" placeholder="e.g. court" required><button>Enrol</button></form></div>
"""

PAGES["register"] = """
<div class="card"><h1>Register with the authentication server</h1>
<p>The server creates the Secret Code, the secret circle origin and radius, and a long-term key from the optimiser. The credential file is shown once; keep it with the password.</p>
<form method="post"><label>User ID</label><input type="text" name="user" required>
<label>Password</label><input type="password" name="password" required>
<label>Role</label><select name="role"><option>investigator</option><option>auditor</option><option>admin</option></select>
<button>Register</button></form></div>
{% if credential %}<div class="card"><h2>Credential for {{ credential.user_id }}</h2>
<textarea readonly>{{ credential_json }}</textarea>
<a class="btn" href="{{ url_for('download_credential') }}">Download credential file</a>
<a class="btn secondary" href="{{ url_for('login') }}">Go to login</a></div>{% endif %}
"""

PAGES["login"] = """
<div class="card"><h1>SBVM authentication</h1>
<p>The client derives <code>t = H(SC || ID || TS)</code> and sends the matching point on the user's secret circle. The server checks the password, the time window, replay, the circle equation and the secret code.</p>
<form method="post" enctype="multipart/form-data">
<label>Credential file</label><input type="file" name="cred_file" accept=".json">
<label>&hellip; or paste the credential JSON</label><textarea name="cred_json" placeholder='{"user_id": ..., "secret_code": ..., "origin": [...], "radius": ...}'></textarea>
<label>Password</label><input type="password" name="password" required>
<button>Authenticate</button></form></div>
{% if proof %}<div class="card"><h2>Request sent</h2><table class="kv">
<tr><td>time stamp (ms)</td><td class="mono">{{ proof.timestamp }}</td></tr>
<tr><td>Ax</td><td class="mono">{{ proof.point[0] }}</td></tr><tr><td>By</td><td class="mono">{{ proof.point[1] }}</td></tr></table></div>{% endif %}
"""

PAGES["store"] = """
<div class="card"><h1>Store evidence</h1>
<p>EEO key generation &rarr; AES-256-GCM &rarr; shards replicated across peers &rarr; MHE wrap of the key under the custodians' joint key &rarr; sealed ledger block.</p>
{% if not user %}<p class="flash info">Log in first (role investigator or admin).</p>{% endif %}
<form method="post" enctype="multipart/form-data">
<label>Evidence file</label><input type="file" name="file" required>
<label>Case id</label><input type="text" name="case" placeholder="CASE-2025-017" required>
<label>Description</label><input type="text" name="description">
<label>Custodians (all are needed to decrypt)</label>
{% for p in custodians %}<label class="chk"><input type="checkbox" name="custodians" value="{{ p }}" checked> {{ p }}</label>{% endfor %}
{% if not custodians %}<p>No custodians enrolled yet &ndash; enrol one on the dashboard.</p>{% endif %}
<button {% if not user or not custodians %}disabled{% endif %}>Encrypt and store</button></form></div>
{% if receipt %}<div class="card"><h2>Stored</h2><table class="kv">
<tr><td>evidence id</td><td class="mono"><a href="{{ url_for('evidence', evidence_id=receipt.evidence_id) }}">{{ receipt.evidence_id }}</a></td></tr>
<tr><td>ledger block</td><td>#{{ receipt.block_index }} <span class="mono">{{ receipt.block_hash[:24] }}&hellip;</span></td></tr>
<tr><td>Merkle root</td><td class="mono">{{ receipt.merkle_root[:32] }}&hellip;</td></tr>
<tr><td>shards</td><td>{{ receipt.shards }}</td></tr><tr><td>key fitness (EEO)</td><td>{{ '%.4f'|format(receipt.key_fitness) }}</td></tr>
<tr><td>timings</td><td>{% for k, v in receipt.timings_ms.items() %}{{ k }} {{ '%.1f'|format(v) }} ms{% if not loop.last %} &middot; {% endif %}{% endfor %}</td></tr></table></div>{% endif %}
"""

PAGES["evidence"] = """
<div class="card"><h1>Evidence {{ m.evidence_id }}</h1><table class="kv">
<tr><td>case</td><td>{{ m.case_id }}</td></tr><tr><td>file</td><td>{{ m.filename }} ({{ m.size }} bytes)</td></tr>
<tr><td>description</td><td>{{ m.description }}</td></tr><tr><td>owner</td><td>{{ m.owner }}</td></tr>
<tr><td>plaintext SHA-256</td><td class="mono">{{ m.sha256_plain }}</td></tr><tr><td>ciphertext SHA-256</td><td class="mono">{{ m.sha256_cipher }}</td></tr>
<tr><td>Merkle root</td><td class="mono">{{ m.shards.merkle_root }}</td></tr>
<tr><td>shards</td><td>{{ m.shards.leaves|length }} &times; {{ m.shards.shard_size }} B, on peers {% for d, ps in m.shards.location.items() %}[{{ ps|join(',') }}]{% endfor %}</td></tr>
<tr><td>custodians</td><td>{{ m.custodians|join(', ') }}</td></tr><tr><td>cipher</td><td>{{ m.cipher }} &middot; MHE group {{ m.mhe.bits }} bits &middot; wrapped key limbs {{ m.mhe.wrapped_dek|length }}</td></tr>
<tr><td>key fitness</td><td>{{ m.key_fitness }}</td></tr></table></div>
<div class="grid">
<div class="card"><h2>Verify (no keys needed)</h2>
<form method="post" action="{{ url_for('verify', evidence_id=m.evidence_id) }}"><button>Run verification</button></form>
{% if report %}<table class="kv" style="margin-top:12px">
{% for k in ['chain_ok','block_ok','manifest_ok','shards_ok','merkle_ok'] %}<tr><td>{{ k }}</td><td>{% if report[k] %}<span class="badge ok">ok</span>{% else %}<span class="badge bad">failed</span>{% endif %}</td></tr>{% endfor %}
<tr><td>replicas</td><td>{{ report.shard_audit.replicas_ok }} ok, {{ report.shard_audit.replicas_bad }} bad</td></tr>
<tr><td>time</td><td>{{ '%.1f'|format(report.timings_ms.verification) }} ms</td></tr>
{% if report.problems %}<tr><td>problems</td><td>{{ report.problems|join('; ') }}</td></tr>{% endif %}</table>{% endif %}</div>
<div class="card"><h2>Retrieve (joint decryption)</h2>
<form method="post" action="{{ url_for('retrieve', evidence_id=m.evidence_id) }}">
<label>Custodian keys to use</label>{% for p in m.custodians %}<label class="chk"><input type="checkbox" name="custodians" value="{{ p }}" checked> {{ p }}</label>{% endfor %}
<p style="font-size:13px;color:var(--muted)">Untick one to see the multikey property: decryption fails unless every custodian contributes.</p>
<button {% if not user %}disabled{% endif %}>Verify, unwrap and download</button></form></div></div>
<div class="card"><h2>Chain of custody</h2><table><tr><th>block</th><th>action</th><th>user</th><th>detail</th><th>hash</th></tr>
{% for e in trail %}<tr><td>#{{ e.block }}</td><td>{{ e.action }}</td><td>{{ e.user }}</td><td>{{ e.detail }}</td><td class="mono">{{ e.hash[:20] }}&hellip;</td></tr>{% endfor %}</table></div>
"""

PAGES["ledger"] = """
<div class="card"><h1>Ledger {% if ok %}<span class="badge ok">chain intact</span>{% else %}<span class="badge bad">chain broken</span>{% endif %}</h1>
{% for p in problems %}<div class="flash bad">{{ p }}</div>{% endfor %}
<table><tr><th>#</th><th>kind</th><th>summary</th><th>hash</th><th>prev</th><th>nonce</th><th>seal</th></tr>
{% for b in blocks %}<tr><td>{{ b.index }}</td><td>{{ b.kind }}</td>
<td>{% if b.kind == 'evidence' %}<a href="{{ url_for('evidence', evidence_id=b.payload.evidence_id) }}">{{ b.payload.evidence_id }}</a> {{ b.payload.filename }} (case {{ b.payload.case_id }}){% elif b.kind == 'custody' %}{{ b.payload.action }} {{ b.payload.evidence_id }} by {{ b.payload.user }}{% else %}{{ b.payload.note }}{% endif %}</td>
<td class="mono">{{ b.hash[:18] }}&hellip;</td><td class="mono">{{ b.prev_hash[:12] }}&hellip;</td><td>{{ b.nonce }}</td><td class="mono">{{ b.sbvm_tag[:12] }}&hellip;</td></tr>{% endfor %}</table></div>
"""

PAGES["audit"] = """
<div class="card"><h1>Homomorphic case audit</h1>
<p>The server adds the MHE ciphertexts of every evidence item in the case; only the totals are decrypted, jointly by the custodians.</p>
<form method="post"><label>Case id</label><input type="text" name="case" value="{{ case or '' }}" required>
<label>Custodian keys</label>{% for p in custodians %}<label class="chk"><input type="checkbox" name="custodians" value="{{ p }}" checked> {{ p }}</label>{% endfor %}
<button>Compute</button></form></div>
{% if result %}<div class="card"><h2>Result for {{ result.case_id }}</h2><table class="kv">
<tr><td>ciphertexts combined</td><td>{{ result.ciphertexts_combined }}</td></tr><tr><td>reference set</td><td>{{ result.references|join(', ') }}</td></tr>
<tr><td>evidence count</td><td>{{ result.evidence_count }}</td></tr><tr><td>total size</td><td>{{ result.total_size_kb }} KB</td></tr></table></div>{% endif %}
"""


def create_app(root: str = "storage", mhe_bits: int = 2048, n_peers: int = 4, replication: int = 2) -> Flask:
    app = Flask(__name__)
    app.secret_key = os.environ.get("DFA_AOKGE_SECRET") or secrets.token_hex(32)
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024 * 1024
    model = DFAAOKGE(root, n_peers=n_peers, replication=replication, mhe_bits=mhe_bits)
    app.config["MODEL"] = model

    # ------------------------------------------------------------ helpers
    def current_session() -> Optional[Session]:
        d = http_session.get("sbvm")
        if not d:
            return None
        s = Session(d["user_id"], d["token"], bytes.fromhex(d["session_key"]), d["issued_at"], d["expires_at"])
        try:
            model.cas.check_session(s)
        except AuthError:
            http_session.pop("sbvm", None)
            return None
        return s

    def render(page: str, title: str, **ctx: Any) -> str:
        s = current_session()
        ctx.setdefault("user", s.user_id if s else None)
        ctx.setdefault("role", model.cas.role_of(s.user_id) if s else None)
        body = render_template_string(PAGES[page], **ctx)
        return render_template_string(BASE, title=title, body=body, user=ctx["user"], role=ctx["role"])

    def selected_custodians() -> list:
        return request.form.getlist("custodians")

    # ------------------------------------------------------------- routes
    @app.route("/")
    def index():
        ok, _ = model.ledger.verify_chain()
        return render("index", "dashboard", evidence=model.list_evidence(), blocks=len(model.ledger.blocks),
                      chain_ok=ok, peers=model.peers.n_peers, replication=model.peers.replication,
                      custodians=model.parties)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        cred = None
        if request.method == "POST":
            try:
                cred = model.register_user(request.form["user"].strip(), request.form["password"], request.form.get("role", "investigator"))
                http_session["pending_credential"] = cred.to_dict()
                flash(f"user '{cred.user_id}' registered; download the credential now", "ok")
            except AuthError as exc:
                flash(str(exc), "bad")
        return render("register", "register", credential=cred,
                      credential_json=json.dumps(cred.to_dict(), indent=2) if cred else None)

    @app.route("/credential.json")
    def download_credential():
        d = http_session.get("pending_credential")
        if not d:
            abort(404)
        return send_file(io.BytesIO(json.dumps(d, indent=2).encode()), mimetype="application/json",
                         as_attachment=True, download_name=f"{d['user_id']}.cred.json")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        proof = None
        if request.method == "POST":
            raw = ""
            f = request.files.get("cred_file")
            if f and f.filename:
                raw = f.read().decode("utf-8", "replace")
            raw = raw or request.form.get("cred_json", "")
            try:
                cred = Credential.from_dict(json.loads(raw))
                from .sbvm import SBVMClient
                proof = SBVMClient(cred, request.form["password"]).build_request()
                s = model.cas.authenticate(proof)
                http_session["sbvm"] = s.to_dict()
                flash(f"SBVM authentication succeeded for {s.user_id}", "ok")
                return redirect(url_for("index"))
            except (ValueError, KeyError, TypeError):
                flash("credential JSON is missing or malformed", "bad")
            except AuthError as exc:
                flash(f"authentication rejected: {exc}", "bad")
        return render("login", "login", proof=proof)

    @app.route("/logout")
    def logout():
        s = current_session()
        if s:
            model.logout(s)
        http_session.pop("sbvm", None)
        flash("logged out", "info")
        return redirect(url_for("index"))

    @app.route("/custodians", methods=["POST"])
    def enroll():
        try:
            kp = model.enroll_custodian(request.form["party"].strip())
            flash(f"custodian '{kp.party_id}' enrolled", "ok")
        except StorageError as exc:
            flash(str(exc), "bad")
        return redirect(url_for("index"))

    @app.route("/store", methods=["GET", "POST"])
    def store():
        receipt = None
        s = current_session()
        if request.method == "POST":
            if not s:
                flash("log in first", "bad")
                return redirect(url_for("login"))
            f = request.files.get("file")
            if not f or not f.filename:
                flash("choose a file", "bad")
            else:
                tmpdir = tempfile.mkdtemp(prefix="dfa_up_")
                path = os.path.join(tmpdir, os.path.basename(f.filename))
                f.save(path)
                try:
                    receipt = model.store_evidence(s, path, request.form["case"].strip(), selected_custodians(),
                                                   request.form.get("description", ""))
                    flash(f"evidence {receipt.evidence_id} stored in block #{receipt.block_index}", "ok")
                except (AuthError, StorageError) as exc:
                    flash(str(exc), "bad")
                finally:
                    try:
                        os.remove(path)
                        os.rmdir(tmpdir)
                    except OSError:
                        pass
        return render("store", "store", custodians=list(model.parties), receipt=receipt)

    @app.route("/evidence/<evidence_id>")
    def evidence(evidence_id):
        try:
            m = model._load_manifest(evidence_id)
        except StorageError:
            abort(404)
        report = http_session.pop(f"report:{evidence_id}", None)
        return render("evidence", evidence_id, m=m, trail=model.custody_trail(evidence_id), report=report)

    @app.route("/evidence/<evidence_id>/verify", methods=["POST"])
    def verify(evidence_id):
        rep = model.verify_evidence(evidence_id, current_session())
        http_session[f"report:{evidence_id}"] = rep.to_dict()
        flash("verification passed" if rep.ok else "verification FAILED: " + "; ".join(rep.problems), "ok" if rep.ok else "bad")
        return redirect(url_for("evidence", evidence_id=evidence_id))

    @app.route("/evidence/<evidence_id>/retrieve", methods=["POST"])
    def retrieve(evidence_id):
        s = current_session()
        if not s:
            flash("log in first", "bad")
            return redirect(url_for("login"))
        try:
            keys = model.load_custodian_keys(selected_custodians())
            res = model.retrieve_evidence(s, evidence_id, keys)
        except (AuthError, StorageError) as exc:
            flash(f"retrieval refused: {exc}", "bad")
            return redirect(url_for("evidence", evidence_id=evidence_id))
        return send_file(io.BytesIO(res.data), as_attachment=True, download_name=res.filename,
                         mimetype="application/octet-stream")

    @app.route("/ledger")
    def ledger():
        ok, problems = model.ledger.verify_chain()
        return render("ledger", "ledger", ok=ok, problems=problems, blocks=[b.to_dict() for b in model.ledger.blocks])

    @app.route("/audit", methods=["GET", "POST"])
    def audit():
        result, case = None, None
        if request.method == "POST":
            case = request.form["case"].strip()
            try:
                result = model.homomorphic_audit(case, model.load_custodian_keys(selected_custodians()))
            except (StorageError, Exception) as exc:  # MHEError when keys are missing
                flash(f"audit failed: {exc}", "bad")
        return render("audit", "audit", custodians=list(model.parties), result=result, case=case)

    @app.route("/health")
    def health():
        return Response(json.dumps({"version": __version__, "blocks": len(model.ledger.blocks)}), mimetype="application/json")

    return app


def serve(root: str = "storage", host: str = "127.0.0.1", port: int = 5000, mhe_bits: int = 2048,
          n_peers: int = 4, replication: int = 2, debug: bool = False) -> None:
    app = create_app(root, mhe_bits=mhe_bits, n_peers=n_peers, replication=replication)
    print(f"DFA-AOKGE dashboard on http://{host}:{port}  (store: {os.path.abspath(root)})")
    app.run(host=host, port=port, debug=debug, use_reloader=False)
