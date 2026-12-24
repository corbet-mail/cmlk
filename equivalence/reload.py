#!/usr/bin/env python3
"""Does a refused reload matter? A certificate object is created on a throwaway server and only some of the reloads
are run; which certificate does a TLS listener serve then?"""

import os
import ssl
import sys
import time

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from fake import Compare, Stalwart, certificate, engines, free_port  # noqa: E402

compare = Compare(os.path.dirname(here))
tmp = compare.tmp
crt, key = certificate(tmp, "wanted", names=["a.example.test"])
for server, cli, label in engines():
    for number, reloads in enumerate((["ReloadTlsCertificates"], ["ReloadSettings"], ["ReloadSettings", "ReloadTlsCertificates"])):
        port = free_port()
        listener = {"@type": "create", "object": "NetworkListener", "value": {"tls1": {"name": "https", "protocol": "http", "bind": {f"127.0.0.1:{port}": True}, "useTls": True, "implicitTls": True}}}
        mail = Stalwart(server, cli, os.path.join(tmp, f"{label}-{number}"), lines=[listener])

        def served():
            time.sleep(1)
            try:
                pem = ssl.get_server_certificate(("127.0.0.1", port), timeout=10)
            except OSError as e:
                return f"no handshake ({type(e).__name__})"
            return "the new one" if ssl.PEM_cert_to_DER_cert(pem) == ssl.PEM_cert_to_DER_cert(open(crt).read()) else "another one"

        before = served()
        made = mail.call("x:Certificate/set", {"create": {"c": {"certificate": {"@type": "File", "filePath": crt}, "privateKey": {"@type": "File", "filePath": key}}}})
        assert "c" in made["created"], made
        for n, name in enumerate(reloads):
            mail.call("x:Action/set", {"create": {f"r{n}": {"@type": name}}})
        print(f"{label}: before {before}; after {' + '.join(reloads)}: {served()}")
        mail.stop()
