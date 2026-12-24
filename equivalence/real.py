#!/usr/bin/env python3
"""The same comparison against a throwaway Stalwart server: each program gets a fresh server, the outputs and the
certificate objects they leave behind are compared.
CML_TEST_STALWART=<server> CML_TEST_STALWART_CLI=<stalwart-cli> python3 equivalence/real.py"""

import os
import sys

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from fake import ADMIN, Compare, Stalwart, certificate, engines  # noqa: E402

compare = Compare(os.path.dirname(here))
tmp = compare.tmp
# the server counts the common name of the certificate (tls.example.test) as one of its names
SANS = ["a.example.test", "b.example.test", "tls.example.test"]
internal, imap = os.path.join(tmp, "internal"), os.path.join(tmp, "imap")
os.makedirs(internal)
os.makedirs(imap)
for d, names in ((internal, SANS), (imap, ["web.example.test"])):
    crt, key = certificate(d, "tls", names=names)
    os.rename(crt, os.path.join(d, "tls.crt"))
ca = certificate(tmp, "ca")
target = os.path.abspath(compare.target)
wrap = ["bwrap", "--die-with-parent", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
        "--ro-bind", "/etc", "/etc", "--proc", "/proc", "--dev", "/dev"]
for path in {compare.repo, target} | {os.path.dirname(os.path.abspath(p)) for e in engines() for p in e[:2]}:
    wrap += ["--ro-bind", path, path]
wrap += ["--ro-bind-try", os.path.realpath("/etc/resolv.conf"), os.path.realpath("/etc/resolv.conf"), "--bind", tmp, tmp, "--ro-bind", internal, "/tls-internal", "--ro-bind", imap, "/tls-imap"]

for server, cli, label in engines():
    for case, sans, expected in (
        ("create, then unchanged", ",".join(SANS), ["certs: created\n", "certs: unchanged\n"]),
        ("other names declared: reloaded every run", "c.example.test", ["certs: created\n", "certs: reloaded (SANs were ['a.example.test', 'b.example.test', 'tls.example.test'])\n"]),
    ):
        seen = {}
        for which, command in compare.programs("cmlk-certs-apply").items():
            mail = Stalwart(server, cli, os.path.join(tmp, f"{label}-{which}-{len(sans)}"), wrap=wrap)
            env = {"STALWART_URL": mail.url, "STALWART_CA": ca[0], "CERT_SANS": sans, "STALWART_RECOVERY_ADMIN": ADMIN}
            outputs = [compare.run(command, env, wrap) for _ in expected]
            ids = mail.call("x:Certificate/query", {})["ids"]
            objects = [(o["certificate"], o.get("privateKey", {}).get("filePath"), o.get("subjectAlternativeNames")) for o in mail.call("x:Certificate/get", {"ids": ids})["list"]]
            seen[which] = (outputs, objects)
            mail.stop()
        problems = []
        if seen["python"] != seen["rust"]:
            problems.append(f"python {seen['python']}\n      rust   {seen['rust']}")
        if [o for _, o, _ in seen["python"][0]] != expected:
            problems.append(f"expected {expected}, got {seen['python']}")
        compare.report(f"{label}: {case}", problems)
compare.finish()
