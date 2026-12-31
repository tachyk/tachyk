#!/usr/bin/env python3
"""Kubernetes API pod benchmark against a local tachyk --k8s-http endpoint (mTLS).

Modes:
  create N C   : create N restricted-compliant pods that sleep, concurrency C; report pods/s and latency
  lifecycle N  : create N pods running /bin/true sequentially via the agent; time create -> Succeeded
"""
import http.client, json, ssl, sys, time, threading, statistics

HOST, PORT = "127.0.0.1", 6443
PKI = sys.argv[1]
mode = sys.argv[2]
n = int(sys.argv[3])
conc = int(sys.argv[4]) if len(sys.argv) > 4 else 1
ns = sys.argv[5]

ctx = ssl.create_default_context(cafile=PKI + "/ca.crt")
ctx.load_cert_chain(PKI + "/admin.crt", PKI + "/admin.key")
# tachyk cert init omits the Authority Key Identifier; keep chain and hostname checks, drop only the strict extension check.
ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT

def conn():
    return http.client.HTTPSConnection(HOST, PORT, context=ctx, timeout=60)

def req(c, method, path, body=None):
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=headers)
    r = c.getresponse()
    b = r.read()
    return r.status, b

def pod(name, command):
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name},
        "spec": {
            "restartPolicy": "Never",
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": "c", "image": "127.0.0.1:5000/busybox:bench", "imagePullPolicy": "IfNotPresent", "command": command,
                "securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": True, "runAsUser": 65534,
                                    "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}},
            }],
        },
    }

c0 = conn()
st, b = req(c0, "POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
if st not in (200, 201, 409):
    print("namespace create failed", st, b[:300]); sys.exit(2)

if mode == "create":
    lat = []
    errors = []
    lock = threading.Lock()
    counter = [0]
    def worker(wid):
        c = conn()
        while True:
            with lock:
                i = counter[0]
                if i >= n:
                    return
                counter[0] += 1
            t0 = time.perf_counter()
            st, b = req(c, "POST", f"/api/v1/namespaces/{ns}/pods", pod(f"p-{i:05d}", ["/bin/sleep", "3600"]))
            dt = (time.perf_counter() - t0) * 1000
            with lock:
                if st in (200, 201):
                    lat.append(dt)
                else:
                    errors.append((st, b[:200].decode(errors="replace")))
    ts = [threading.Thread(target=worker, args=(w,)) for w in range(conc)]
    t0 = time.perf_counter()
    for t in ts: t.start()
    for t in ts: t.join()
    el = time.perf_counter() - t0
    lat.sort()
    def pct(p):
        return lat[min(len(lat) - 1, int(len(lat) * p))] if lat else float("nan")
    print(json.dumps({"mode": "k8s_create", "n": n, "conc": conc, "ok": len(lat), "errors": len(errors),
                      "pods_per_s": len(lat) / el, "p50_ms": pct(0.5), "p95_ms": pct(0.95), "p99_ms": pct(0.99),
                      "elapsed_s": el, "sample_error": errors[0] if errors else None}))
elif mode == "lifecycle":
    lat = []
    errors = []
    c = conn()
    for i in range(n):
        name = f"l-{i:05d}"
        t0 = time.perf_counter()
        st, b = req(c, "POST", f"/api/v1/namespaces/{ns}/pods", pod(name, ["/bin/true"]))
        if st not in (200, 201):
            errors.append((st, b[:300].decode(errors="replace")))
            continue
        deadline = time.perf_counter() + 30
        while True:
            st, b = req(c, "GET", f"/api/v1/namespaces/{ns}/pods/{name}")
            try:
                phase = json.loads(b).get("status", {}).get("phase")
            except Exception:
                phase = None
            if phase in ("Succeeded", "Failed"):
                break
            if time.perf_counter() > deadline:
                break
            time.sleep(0.002)
        dt = (time.perf_counter() - t0) * 1000
        if phase == "Succeeded":
            lat.append(dt)
        else:
            errors.append((phase, b[:400].decode(errors="replace")))
    lat.sort()
    def pct(p):
        return lat[min(len(lat) - 1, int(len(lat) * p))] if lat else float("nan")
    print(json.dumps({"mode": "k8s_lifecycle", "n": n, "ok": len(lat), "errors": len(errors),
                      "p50_ms": pct(0.5), "p95_ms": pct(0.95), "p99_ms": pct(0.99),
                      "mean_ms": statistics.mean(lat) if lat else None,
                      "sample_error": errors[0] if errors else None}))
