#!/usr/bin/env python3
"""Compares tools/cmlk-certs-apply with the Rust program of the same name against a local fake server: requests,
output, exit code. Needs python3, openssl, bwrap (for the two fixed certificate paths) and `cargo build`.
Run from the repository: python3 equivalence/run.py"""

import copy
import datetime
import os
import sys

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from fake import Compare, Fake, certificate  # noqa: E402

compare = Compare(os.path.dirname(here))
tmp = compare.tmp
NAME = "cmlk-certs-apply"
ADMIN = "admin:pa:ss word"
CRT = "/tls-internal/tls.crt"
SANS = "a.example.test, b.example.test,,"
MATCH = {"id": "c1", "certificate": {"@type": "File", "filePath": CRT}, "subjectAlternativeNames": {"a.example.test": True, "b.example.test": True}}
OTHER = {"id": "c0", "certificate": {"@type": "File", "filePath": "/tls-imap/tls.crt"}, "subjectAlternativeNames": {"web.example.test": True}}

now = datetime.datetime.now(datetime.timezone.utc)
stamp = lambda minutes: (now - datetime.timedelta(minutes=minutes)).strftime("%Y%m%d%H%M%SZ")
dirs = {}
for label, internal, imap in [("old", 600, 600), ("internal-fresh", 5, 600), ("imap-fresh", 600, 5), ("both-fresh", 1, 2), ("just-old", 31, 600), ("future", -60, 600), ("garbage", None, 600), ("missing", None, None)]:
    pair = []
    for sub, minutes in (("internal", internal), ("imap", imap)):
        d = os.path.join(tmp, label, sub)
        os.makedirs(d)
        if minutes is not None:
            crt, key = certificate(d, "tls", not_before=stamp(minutes))
            os.rename(crt, os.path.join(d, "tls.crt"))
        elif label == "garbage":
            open(os.path.join(d, "tls.crt"), "w").write("not a certificate\n")
        pair.append(d)
    dirs[label] = pair

ca = certificate(tmp, "ca")
leaf = certificate(tmp, "leaf", ca=ca)


def wrap(label):
    internal, imap = dirs[label]
    cmd = ["bwrap", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
           "--ro-bind", "/etc", "/etc", "--proc", "/proc", "--dev", "/dev", "--ro-bind", compare.repo, compare.repo]
    target = os.path.abspath(compare.target)
    if not target.startswith(compare.repo + os.sep):
        cmd += ["--ro-bind", target, target]
    return cmd + ["--bind", tmp, tmp, "--ro-bind", internal, "/tls-internal", "--ro-bind", imap, "/tls-imap"]


def server(certs, refuse=(), error=(), strip=()):
    state = {"certs": copy.deepcopy(certs), "reload_refused": False}

    def answer(method, args):
        if method in error:
            return "error", {"type": "forbidden", "description": "not allowed here"}
        if method in strip:
            return method, {}
        if method == "x:Certificate/query":
            return method, {"ids": [c["id"] for c in state["certs"]]}
        if method == "x:Certificate/get":
            return method, {"list": state["certs"], "state": "1"}
        if method == "x:Certificate/set":
            if "create" in refuse:
                return method, {"notCreated": {"internal": {"type": "invalidProperties", "description": "no such file", "properties": ["certificate", "privateKey"]}}}
            if "create-bare" in refuse:
                return method, {"notCreated": {"internal": {}}}
            state["certs"].append(dict(args["create"]["internal"], id="c9", subjectAlternativeNames=MATCH["subjectAlternativeNames"]))
            return method, {"created": {"internal": {"id": "c9"}}}
        if method == "x:Action/set":
            (key, value), = args["create"].items()
            if value["@type"] == "ReloadSettings" and "once" in refuse and not state["reload_refused"]:
                state["reload_refused"] = True
                return method, {"notCreated": {key: {"type": "serverFail"}}}
            if value["@type"] in refuse:
                return method, {"notCreated": {key: {"type": "serverFail"}}}
            return method, {"created": {key: {"id": "x"}}}
        raise AssertionError(method)

    return answer


def reloads_tls(request):
    return "ReloadTlsCertificates" in str(request)


def case(name, certs, expect_code=0, expect=None, label="old", env=None, drop=(), runs=1, tls=None, fault=None, errors="same", **kw):
    """errors: "same" compares stderr exactly, "any" only that both say something (transport faults)."""
    results = {}
    for which, command in compare.programs(NAME).items():
        fake = Fake(server(certs, **kw), fault=fault, tls=tls)
        e = {"STALWART_URL": fake.url + "/", "STALWART_CA": ca[0], "CERT_SANS": SANS, "STALWART_RECOVERY_ADMIN": ADMIN}
        e.update(env or {})
        for k in drop:
            del e[k]
        out, logs = [], []
        for _ in range(runs):
            fake.posts = 0
            start = len(fake.log)
            out.append(compare.run(command, e, wrap(label)))
            logs.append(fake.log[start:])
        fake.stop()
        results[which] = (out, logs)
    (py, py_log), (rs, rs_log) = results["python"], results["rust"]
    problems = []
    # Intended differences: the Rust program ends every run with the TLS reload, so it dates no certificate file.
    py = [(c, "certs: unchanged\n" if o.startswith("certs: reloaded the TLS certificates") else o, e) for c, o, e in py]
    py_log = [list(log) for log in py_log]
    for i, (theirs, ours) in enumerate(zip(py_log, rs_log)):
        if py[i][0] == 0 and not any(reloads_tls(q) for q in theirs) and ours and reloads_tls(ours[-1]):
            theirs.append(ours[-1])
    for i, ((pc, po, pe), (rc, ro, re)) in enumerate(zip(py, rs)):
        if pc != rc:
            problems.append(f"run {i}: exit {pc} python, {rc} rust: {pe!r} {re!r}")
        if po != ro:
            problems.append(f"run {i}: stdout {po!r} python, {ro!r} rust")
        # Error lines are compared by their beginning: the values after it are JSON in the Rust program.
        if errors == "same" and pe.split(": ")[:2] != re.split(": ")[:2]:
            problems.append(f"run {i}: stderr {pe!r} python, {re!r} rust")
        if errors == "any" and bool(pe) != bool(re):
            problems.append(f"run {i}: stderr {pe[-200:]!r} python, {re!r} rust")
        if any(s in ro + re for s in ("pa:ss", "Basic ")):
            problems.append("a secret is printed")
    if py_log != rs_log:
        problems.append(f"requests differ:\n      py {py_log}\n      rs {rs_log}")
    if py[-1][0] != expect_code:
        problems.append(f"expected exit {expect_code}, python gave {py[-1][0]}: {py[-1][2]!r}")
    if expect is not None and expect not in py[-1][1] + py[-1][2]:
        problems.append(f"expected {expect!r} in {py[-1][1]!r} {py[-1][2]!r}")
    compare.report(name, problems)


case("matching object: unchanged", [OTHER, MATCH], expect="certs: unchanged")
case("no object at all: created", [], expect="certs: created")
case("only the public object: created, public untouched", [OTHER], expect="certs: created")
case("second run after a create: unchanged", [], runs=2, expect="certs: unchanged")
case("other SANs: reloaded", [dict(MATCH, subjectAlternativeNames={"old.example.test": True, "b.example.test": True})], expect="certs: reloaded (SANs were ['b.example.test', 'old.example.test'])")
case("no SANs on the object", [dict(MATCH, subjectAlternativeNames=None)], expect="(SANs were [])")
case("two objects for the file: the last one counts", [MATCH, dict(MATCH, id="c2", subjectAlternativeNames={})], expect="(SANs were [])")
for label in ("internal-fresh", "imap-fresh", "both-fresh", "future"):
    case(f"renewal ({label}): TLS reload only", [MATCH], label=label, expect="certs: unchanged")
case("31 minutes old: unchanged", [MATCH], label="just-old", expect="certs: unchanged")
case("a certificate file that cannot be read", [MATCH], label="garbage", expect="certs: unchanged")
case("certificate files missing", [MATCH], label="missing", expect="certs: unchanged")
case("fresh certificate, no object yet: created", [], label="internal-fresh", expect="certs: created")
case("create refused", [], refuse=("create",), expect_code=1, expect="certs: not created: invalidProperties no such file ['certificate', 'privateKey']")
case("create refused without details", [], refuse=("create-bare",), expect_code=1, expect="certs: not created: None")
case("ReloadSettings refused", [], refuse=("ReloadSettings",), expect_code=1, expect="certs: ReloadSettings refused: serverFail")
case("ReloadTlsCertificates refused", [MATCH], label="both-fresh", refuse=("ReloadTlsCertificates",), expect_code=1, expect="certs: ReloadTlsCertificates refused: serverFail")
# A refused reload of a new object is made up for by the next run, which finds the object and reloads TLS again.
case("reload refused after a create: the next run reloads", [], refuse=("once",), runs=2, expect="certs: unchanged")
for method in ("x:Certificate/query", "x:Certificate/get", "x:Certificate/set", "x:Action/set"):
    certs = [] if method in ("x:Certificate/set", "x:Action/set") else [MATCH]
    case(f"method error on {method}", certs, error=(method,), expect_code=1, expect=f"certs: {method} failed: forbidden not allowed here")
case("query answers without ids", [MATCH], strip=("x:Certificate/query",), expect_code=1, errors="any")
case("get answers without list", [MATCH], strip=("x:Certificate/get",), expect_code=1, errors="any")
for fault in (401, 403, 500, 503, 429, "half", "close", "garbage"):
    case(f"server fault on the first request: {fault}", [MATCH], fault=lambda n, m, f=fault: f, expect_code=1, errors="any")
case("half an answer to the create: not repeated", [], fault=lambda n, m: "half" if m == "x:Certificate/set" else None, expect_code=1, errors="any")
case("connection lost during the reload: not repeated", [], fault=lambda n, m: "close" if m == "x:Action/set" else None, expect_code=1, errors="any")
case("server away", [MATCH], env={"STALWART_URL": "http://127.0.0.1:9"}, expect_code=1, errors="any")
for missing in ("STALWART_URL", "CERT_SANS", "STALWART_RECOVERY_ADMIN"):
    case(f"{missing} not set", [MATCH], drop=(missing,), expect_code=1, errors="any", expect=missing)
case("empty credential", [MATCH], env={"STALWART_RECOVERY_ADMIN": ""}, expect_code=1, expect="certs: a credential is empty")
case("empty CERT_SANS: every name differs", [MATCH], env={"CERT_SANS": ""}, expect="certs: reloaded (SANs were")
case("TLS with the CA of the variable", [MATCH], tls=leaf, expect="certs: unchanged")
case("TLS under another CA: refused", [MATCH], tls=leaf, env={"STALWART_CA": certificate(tmp, "stranger")[0]}, expect_code=1, errors="any")
case("CA file missing", [MATCH], env={"STALWART_CA": tmp + "/no-such-file"}, expect_code=1, errors="any")
compare.finish()
