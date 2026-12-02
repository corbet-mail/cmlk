#!/usr/bin/env python3
"""Self-test of tools/cmlk-certs-apply against a stub of Stalwart's JMAP answers (invented names at example.invalid). Run: python3 -I tests/certs-apply.test.py
Proves: the URL and the SAN set come from the environment; a missing object is created and reloaded; a matching object is unchanged; other SANs reload; a refused create fails."""
import importlib.machinery
import importlib.util
import io
import os
import sys
from contextlib import redirect_stdout

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
fails = 0


def load(tool):
    path = os.path.join(here, "..", "tools", tool)
    spec = importlib.util.spec_from_loader(tool, importlib.machinery.SourceFileLoader(tool, path))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def check(what, ok, detail=""):
    global fails
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        fails += 1
        print("      " + str(detail))


def run(m):
    buf = io.StringIO()
    with redirect_stdout(buf):
        try:
            m.main()
        except SystemExit as e:
            return buf.getvalue(), e.code
    return buf.getvalue(), None


def done():
    if fails:
        print(f"{fails} self-test(s) failed", file=sys.stderr)
        sys.exit(1)
    print("all self-tests passed")

os.environ["STALWART_URL"] = "https://stalwart.example.invalid:8443/"
os.environ["CERT_SANS"] = "a.example.invalid, b.example.invalid,,"
os.environ["STALWART_RECOVERY_ADMIN"] = "x:y"
m = load("cmlk-certs-apply")
check("URL from the environment", m.URL == "https://stalwart.example.invalid:8443/jmap/", m.URL)
check("SANs from the environment", m.WANT_SANS == {"a.example.invalid", "b.example.invalid"}, m.WANT_SANS)
m.renewed_recently = lambda: None


def stub(objs, create_ok=True):
    log = []

    def call(admin, method, args):
        log.append(method if method != "x:Action/set" else next(iter(args["create"].values()))["@type"])
        if method == "x:Certificate/query":
            return {"ids": list(range(len(objs)))}
        if method == "x:Certificate/get":
            return {"list": objs}
        if method == "x:Certificate/set":
            return {"created": {"internal": {}}} if create_ok else {"notCreated": {"internal": {"type": "invalid"}}}
        if method == "x:Action/set":
            return {"created": {next(iter(args["create"])): {}}}
        raise AssertionError(method)
    m.call = call
    return log


mine = {"certificate": {"filePath": m.CRT}, "subjectAlternativeNames": {"a.example.invalid": True, "b.example.invalid": True}}
log = stub([mine]); out, code = run(m)
check("matching object: unchanged, no write", "certs: unchanged" in out and code is None and not any(x.endswith("/set") or x in ("ReloadSettings",) for x in log), (out, log))
log = stub([dict(mine, subjectAlternativeNames={"old.example.invalid": True})]); out, code = run(m)
check("other SANs: reloaded", "certs: reloaded" in out and "ReloadTlsCertificates" in log, (out, log))
log = stub([{"certificate": {"filePath": "/elsewhere"}}]); out, code = run(m)
check("missing object: created", "certs: created" in out and "x:Certificate/set" in log, (out, log))
log = stub([], create_ok=False); out, code = run(m)
check("refused create: exit with a message", code not in (None, 0) and "not created" in str(code), (out, code))
done()
