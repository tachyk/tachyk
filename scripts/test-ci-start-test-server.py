#!/usr/bin/env python3
"""Regression tests for CI test-server startup and port isolation."""

import os
from pathlib import Path
import signal
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ci-start-test-server.sh"

SERVER = r"""#!/usr/bin/env python3
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket

args = sys.argv[1:]
native = int(args[args.index("--listen") + 1].rsplit(":", 1)[1])
http = int(args[args.index("--k8s-http") + 1].rsplit(":", 1)[1])
if os.environ.get("FAKE_SERVER_MODE") == "fail":
    print("simulated startup failure", flush=True)
    print("k8s-http server error: simulated", flush=True)
    sys.exit(1)

counter = os.environ.get("FAKE_SERVER_COUNTER")
if counter:
    first = not os.path.exists(counter)
    with open(counter, "a") as f:
        f.write("1\n")
    if first:
        print("k8s-http server error: Address already in use (os error 98)", flush=True)
        import time
        time.sleep(60)
        sys.exit(1)

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", native))
listener.listen()
server = HTTPServer(("127.0.0.1", http), Handler)
print("arguments: " + " ".join(args[6:]), flush=True)
server.serve_forever()
"""


def run(base, name, extra=None):
    env = os.environ.copy()
    env["GITHUB_ENV"] = str(base / (name + ".env"))
    Path(env["GITHUB_ENV"]).write_text("")
    if extra:
        env.update(extra)
    return subprocess.run(
        ["bash", str(SCRIPT), str(base / name), "--insecure-cleartext-http", "--rbac"],
        cwd=base,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=90,
    )


def stop(base):
    for pidfile in base.glob("*/serve.pid"):
        try:
            os.kill(int(pidfile.read_text().strip()), signal.SIGTERM)
        except ProcessLookupError:
            pass


def main():
    with tempfile.TemporaryDirectory(prefix="tachyk-ci-server-test-") as tmp:
        base = Path(tmp)
        (base / "target/debug").mkdir(parents=True)
        binary = base / "target/debug/tachyk"
        binary.write_text(SERVER)
        binary.chmod(0o755)
        try:
            counter = base / "counter"
            first = run(base, "first", {"FAKE_SERVER_COUNTER": str(counter)})
            assert first.returncode == 0, first.stdout + first.stderr
            assert len(counter.read_text().splitlines()) == 2, first.stdout + first.stderr

            second = run(base, "second")
            assert second.returncode == 0, second.stdout + second.stderr

            ports = []
            for name in ["first", "second"]:
                state = base / name
                port = int((state / "http-port").read_text())
                ports.append(port)
                assert 20000 <= port < 30000
                assert (base / (name + ".env")).read_text() == f"TACHYK_CI_HTTP_PORT={port}\n"
                pid = int((state / "serve.pid").read_text())
                os.kill(pid, 0)
                assert "--insecure-cleartext-http --rbac" in (state / "serve.log").read_text()
            assert ports[0] != ports[1]

            failed = run(base, "failed", {"FAKE_SERVER_MODE": "fail"})
            assert failed.returncode != 0
            assert (base / "failed.env").read_text() == ""
            assert not (base / "failed/serve.pid").exists()
            # Other jobs' servers must survive a failed startup.
            for name in ["first", "second"]:
                os.kill(int((base / name / "serve.pid").read_text()), 0)
        finally:
            stop(base)
    print("CI test-server regression tests passed")


if __name__ == "__main__":
    main()
