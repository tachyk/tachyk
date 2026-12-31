#!/usr/bin/env python3
"""Minimal read-only OCI registry serving one locally built image as busybox:bench."""
import hashlib, json, os, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = sys.argv[1]
PORT = int(sys.argv[2])
manifest = open(os.path.join(ROOT, "manifest.json"), "rb").read()
mdigest = "sha256:" + hashlib.sha256(manifest).hexdigest()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def _send(self, code, body=b"", ctype="application/octet-stream", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Docker-Content-Digest", mdigest)
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
    def do_HEAD(self):
        self.do_GET()
    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/v2/" or p == "/v2":
            return self._send(200, b"{}", "application/json")
        if "/manifests/" in p:
            return self._send(200, manifest, "application/vnd.oci.image.manifest.v1+json")
        if "/blobs/" in p:
            digest = p.rsplit("/", 1)[1].split(":")[-1]
            fp = os.path.join(ROOT, "blobs", digest)
            if os.path.exists(fp):
                return self._send(200, open(fp, "rb").read())
        self._send(404, b"{}")

ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
