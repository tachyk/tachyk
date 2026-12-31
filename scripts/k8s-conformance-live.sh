#!/usr/bin/env bash
# Live Kubernetes 1.38 API conformance runner against a real `tachyk serve` binary.
# Usage: scripts/k8s-conformance-live.sh [path-to-tachyk-binary]
set -euo pipefail

BIN="${1:-target/debug/tachyk}"
if [ ! -x "$BIN" ]; then
  echo "Building tachyk binary..."
  cargo build --bin tachyk
  BIN="target/debug/tachyk"
fi

TMPDIR_ROOT="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$TMPDIR_ROOT"
}
trap cleanup EXIT

PASS=0
FAIL=0
pass() { echo "  [PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $1"; FAIL=$((FAIL + 1)); }

http_req() {
  local method="$1" url="$2" ct="${3:-application/json}" body="${4:-}" auth="${5:-}"
  local args=(-s -o "$TMPDIR_ROOT/resp.body" -w "%{http_code}" -X "$method" -H "Content-Type: $ct")
  [ -n "$auth" ] && args+=(-H "Authorization: $auth")
  [ -n "$body" ] && args+=(--data "$body")
  LAST_CODE="$(curl "${args[@]}" "$url")"
}

expect_status() {
  local name="$1" expected="$2"
  if [ "$LAST_CODE" = "$expected" ]; then pass "$name"; else fail "$name (got $LAST_CODE, want $expected)"; fi
}

expect_status_jq() {
  local name="$1" expected="$2" filter="$3"
  if [ "$LAST_CODE" = "$expected" ] && jq -e "$filter" "$TMPDIR_ROOT/resp.body" >/dev/null 2>&1; then
    pass "$name"
  else
    fail "$name (code=$LAST_CODE, filter=$filter)"
  fi
}

wait_ready() {
  local url="$1"
  for _ in $(seq 1 50); do
    if [ "$(curl -s -o /dev/null -w "%{http_code}" "$url/readyz" 2>/dev/null || true)" = "200" ]; then
      return 0
    fi
    sleep 0.1
  done
  echo "Server at $url did not become ready in time" >&2
  return 1
}

# --- Instance 1: Open K8s 1.38 API server ---
PORT_RPC=18401
PORT_K8S=18402
BASE="http://127.0.0.1:$PORT_K8S"
"$BIN" --data-dir "$TMPDIR_ROOT/data1" serve \
  --listen "127.0.0.1:$PORT_RPC" \
  --k8s-http "127.0.0.1:$PORT_K8S" \
  --insecure-cleartext-http \
  >"$TMPDIR_ROOT/serve1.log" 2>&1 &
PIDS+=($!)
wait_ready "$BASE"

echo "1. Health & Discovery"
http_req GET "$BASE/healthz"; expect_status "GET /healthz == 200" 200
http_req GET "$BASE/livez"; expect_status "GET /livez == 200" 200
http_req GET "$BASE/readyz"; expect_status "GET /readyz == 200" 200
http_req GET "$BASE/version"; expect_status_jq "GET /version reports 1.38" 200 '.major=="1" and .minor=="38"'
http_req GET "$BASE/api"; expect_status_jq "GET /api returns APIVersions v1" 200 '.kind=="APIVersions" and (.versions|index("v1")!=null)'
http_req GET "$BASE/api/v1"; expect_status_jq "GET /api/v1 returns APIResourceList" 200 '.kind=="APIResourceList" and .groupVersion=="v1"'
http_req GET "$BASE/apis"; expect_status_jq "GET /apis returns APIGroupList" 200 '.kind=="APIGroupList"'
for grp in apps batch apiextensions.k8s.io admissionregistration.k8s.io networking.k8s.io gateway.networking.k8s.io; do
  http_req GET "$BASE/apis/$grp"; expect_status_jq "GET /apis/$grp returns APIGroup" 200 ".kind==\"APIGroup\" and .name==\"$grp\""
  http_req GET "$BASE/apis/$grp/v1"; expect_status_jq "GET /apis/$grp/v1 returns APIResourceList" 200 '.kind=="APIResourceList"'
done
http_req GET "$BASE/openapi/v2"; expect_status_jq "GET /openapi/v2 returns Swagger 2.0" 200 '.swagger=="2.0" and (.paths["/api/v1/namespaces/{namespace}/pods"]!=null)'

echo "2. CRUD, Selectors, Optimistic Concurrency & Validation"
POD_JSON='{"metadata":{"name":"live-pod","labels":{"app":"web","env":"prod"}},"spec":{"securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"app","image":"nginx:1.25","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}'
http_req POST "$BASE/api/v1/namespaces/default/pods" application/json "$POD_JSON"; expect_status "POST Pod -> 201" 201
RV1="$(jq -r ".metadata.resourceVersion" "$TMPDIR_ROOT/resp.body")"
UID1="$(jq -r ".metadata.uid" "$TMPDIR_ROOT/resp.body")"
http_req POST "$BASE/api/v1/namespaces/default/pods" application/json "$POD_JSON"; expect_status "Duplicate POST Pod -> 409" 409
http_req GET "$BASE/api/v1/namespaces/default/pods/live-pod"; expect_status "GET Pod -> 200" 200
http_req GET "$BASE/api/v1/namespaces/default/pods?labelSelector=app=web&fieldSelector=metadata.name=live-pod"; expect_status_jq "LIST with labelSelector + fieldSelector" 200 '(.items|length)==1'
http_req POST "$BASE/api/v1/namespaces/ns1/configmaps" application/json '{"metadata":{"name":"bad","namespace":"ns2"}}'; expect_status "POST namespace mismatch -> 400" 400
http_req PUT "$BASE/api/v1/namespaces/default/pods/missing" application/json '{"metadata":{"name":"missing"}}'; expect_status "PUT missing resource -> 404" 404
http_req PUT "$BASE/api/v1/namespaces/default/pods/live-pod" application/json '{"metadata":{"name":"other"}}'; expect_status "PUT name mismatch -> 400" 400

POD_V2="{\"metadata\":{\"name\":\"live-pod\",\"resourceVersion\":\"$RV1\",\"labels\":{\"app\":\"web\",\"rev\":\"2\"}},\"spec\":{\"securityContext\":{\"runAsNonRoot\":true,\"seccompProfile\":{\"type\":\"RuntimeDefault\"}},\"containers\":[{\"name\":\"app\",\"image\":\"nginx:1.26\",\"securityContext\":{\"allowPrivilegeEscalation\":false,\"capabilities\":{\"drop\":[\"ALL\"]}}}]}}"
http_req PUT "$BASE/api/v1/namespaces/default/pods/live-pod" application/json "$POD_V2"; expect_status_jq "PUT Pod with matching RV -> 200 + UID preserved" 200 ".metadata.uid==\"$UID1\""
RV2="$(jq -r ".metadata.resourceVersion" "$TMPDIR_ROOT/resp.body")"
if [ "$RV2" -gt "$RV1" ]; then pass "resourceVersion strictly monotonic ($RV1 -> $RV2)"; else fail "resourceVersion not monotonic ($RV1 -> $RV2)"; fi
http_req PUT "$BASE/api/v1/namespaces/default/pods/live-pod" application/json "$POD_V2"; expect_status "PUT Pod with stale RV -> 409 Conflict" 409

echo "3. /status Isolation & All 4 PATCH Types"
http_req PUT "$BASE/api/v1/namespaces/default/pods/live-pod/status" application/json '{"spec":{"containers":[]},"status":{"phase":"Running"}}'; expect_status_jq "PUT /status updates status only" 200 '.status.phase=="Running" and (.spec.containers|length)==1'
http_req PUT "$BASE/api/v1/namespaces/default/pods/live-pod/status" application/json "{\"metadata\":{\"resourceVersion\":\"$RV1\"},\"status\":{\"phase\":\"Failed\"}}"; expect_status "PUT /status stale RV -> 409" 409
http_req PATCH "$BASE/api/v1/namespaces/default/pods/live-pod" application/merge-patch+json '{"metadata":{"labels":{"merge":"ok"}}}'; expect_status_jq "PATCH Merge Patch" 200 '.metadata.labels.merge=="ok"'
http_req PATCH "$BASE/api/v1/namespaces/default/pods/live-pod" application/strategic-merge-patch+json '{"spec":{"containers":[{"name":"app","image":"nginx:1.27"}]}}'; expect_status_jq "PATCH Strategic Merge Patch" 200 '.spec.containers[0].image=="nginx:1.27"'
http_req PATCH "$BASE/api/v1/namespaces/default/pods/live-pod" application/json-patch+json '[{"op":"add","path":"/metadata/labels/jp","value":"yes"}]'; expect_status_jq "PATCH RFC 6902 JSON Patch" 200 '.metadata.labels.jp=="yes"'
http_req PATCH "$BASE/api/v1/namespaces/default/pods/live-pod" application/json-patch+json '[{"op":"test","path":"/metadata/labels/jp","value":"no"}]'; expect_status "PATCH JSON Patch failing test -> 422" 422
http_req PATCH "$BASE/api/v1/namespaces/default/configmaps/ssa-live?fieldManager=cli" application/apply-patch+json '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ssa-live"},"data":{"k":"v1"}}'; expect_status "PATCH SSA create -> 201" 201
http_req PATCH "$BASE/api/v1/namespaces/default/configmaps/ssa-live?fieldManager=gitops" application/apply-patch+json '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ssa-live"},"data":{"k":"v2"}}'; expect_status "PATCH SSA conflict -> 409" 409
http_req PATCH "$BASE/api/v1/namespaces/default/configmaps/ssa-live?fieldManager=gitops&force=true" application/apply-patch+json '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ssa-live"},"data":{"k":"v2"}}'; expect_status_jq "PATCH SSA force=true -> 200" 200 '.data.k=="v2"'

echo "4. Dynamic CRD, CEL Admission, NetworkPolicy, Gateway API & Metrics"
CRD_JSON='{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"gadgets.live.example.io"},"spec":{"group":"live.example.io","scope":"Namespaced","names":{"plural":"gadgets","singular":"gadget","kind":"Gadget","listKind":"GadgetList"},"versions":[{"name":"v1","served":true,"storage":true,"subresources":{"status":{}}}]}}'
http_req POST "$BASE/apis/apiextensions.k8s.io/v1/customresourcedefinitions" application/json "$CRD_JSON"; expect_status "POST CRD -> 201" 201
http_req GET "$BASE/apis/live.example.io"; expect_status_jq "GET /apis/live.example.io -> 200" 200 '.kind=="APIGroup"'
http_req POST "$BASE/apis/live.example.io/v1/namespaces/default/gadgets" application/json '{"metadata":{"name":"g1"},"spec":{"power":10}}'; expect_status "POST Custom Resource -> 201" 201

VAP_JSON='{"metadata":{"name":"require-team"},"spec":{"matchConstraints":{"resourceRules":[{"apiGroups":[""],"apiVersions":["v1"],"operations":["CREATE"],"resources":["secrets"]}]},"validations":[{"expression":"has(object.metadata.labels) && has(object.metadata.labels.team)","message":"team label required"}]}}'
http_req POST "$BASE/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies" application/json "$VAP_JSON"; expect_status "POST ValidatingAdmissionPolicy -> 201" 201
VAPB_JSON='{"metadata":{"name":"require-team-binding"},"spec":{"policyName":"require-team","validationActions":["Deny"]}}'
http_req POST "$BASE/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings" application/json "$VAPB_JSON" >/dev/null || true
http_req POST "$BASE/api/v1/namespaces/default/secrets" application/json '{"metadata":{"name":"bad-sec"}}'; expect_status "CEL denies non-compliant Secret -> 422" 422
http_req POST "$BASE/api/v1/namespaces/default/secrets" application/json '{"metadata":{"name":"ok-sec","labels":{"team":"core"}}}'; expect_status "CEL allows compliant Secret -> 201" 201

http_req POST "$BASE/apis/networking.k8s.io/v1/namespaces/default/networkpolicies" application/json '{"metadata":{"name":"np1"},"spec":{"podSelector":{}}}'; expect_status "POST NetworkPolicy -> 201" 201
http_req POST "$BASE/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes" application/json '{"metadata":{"name":"r1"},"spec":{"hostnames":["app.example.io"]}}'; expect_status "POST HTTPRoute -> 201" 201
http_req GET "$BASE/metrics"
if [ "$LAST_CODE" = "200" ] && grep -q "tachyk_http_requests_total" "$TMPDIR_ROOT/resp.body"; then pass "GET /metrics exposes Prometheus counters"; else fail "GET /metrics"; fi

echo "5. Watch Streaming & HTTP/2 (h2c)"
CUR_RV="$(curl -s "$BASE/api/v1/namespaces/default/pods" | jq -r ".metadata.resourceVersion")"
curl -sN --max-time 3 "$BASE/api/v1/namespaces/default/pods?watch=true&resourceVersion=$CUR_RV" >"$TMPDIR_ROOT/watch.out" &
WPID=$!
sleep 0.2
http_req POST "$BASE/api/v1/namespaces/default/pods" application/json '{"metadata":{"name":"stream-pod"}}'
http_req PATCH "$BASE/api/v1/namespaces/default/pods/stream-pod" application/merge-patch+json '{"metadata":{"labels":{"step":"2"}}}'
http_req DELETE "$BASE/api/v1/namespaces/default/pods/stream-pod"
sleep 0.3
kill "$WPID" 2>/dev/null || true
wait "$WPID" 2>/dev/null || true
if grep -q '"type":"ADDED"' "$TMPDIR_ROOT/watch.out"; then pass "Watch stream receives ADDED event"; else fail "Watch ADDED missing"; fi
if grep -q '"type":"MODIFIED"' "$TMPDIR_ROOT/watch.out"; then pass "Watch stream receives MODIFIED event"; else fail "Watch MODIFIED missing"; fi
if grep -q '"type":"DELETED"' "$TMPDIR_ROOT/watch.out"; then pass "Watch stream receives DELETED event"; else fail "Watch DELETED missing"; fi

H2_CODE="$(curl -s --http2-prior-knowledge -o "$TMPDIR_ROOT/h2.body" -w "%{http_code}" "$BASE/version" 2>/dev/null || true)"
if [ "$H2_CODE" = "200" ] && jq -e '.minor=="38"' "$TMPDIR_ROOT/h2.body" >/dev/null 2>&1; then pass "HTTP/2 (h2c) prior-knowledge GET /version -> 200"; else fail "HTTP/2 h2c GET /version (code=$H2_CODE)"; fi

http_req DELETE "$BASE/api/v1/namespaces/default/pods/live-pod"; expect_status "DELETE Pod -> 200" 200
http_req DELETE "$BASE/api/v1/namespaces/default/pods/live-pod"; expect_status "Second DELETE Pod -> 404" 404

echo "6. Live RBAC Instance"
PORT_RPC2=18403
PORT_K8S2=18404
BASE2="http://127.0.0.1:$PORT_K8S2"
(umask 077 && printf 'viewer-tok=viewer\nadmin-tok=admin\n' >"$TMPDIR_ROOT/k8s-tokens")
"$BIN" --data-dir "$TMPDIR_ROOT/data2" serve \
  --listen "127.0.0.1:$PORT_RPC2" \
  --k8s-http "127.0.0.1:$PORT_K8S2" \
  --insecure-cleartext-http \
  --rbac \
  --k8s-token-file "$TMPDIR_ROOT/k8s-tokens" \
  >"$TMPDIR_ROOT/serve2.log" 2>&1 &
PIDS+=($!)
wait_ready "$BASE2"

http_req GET "$BASE2/api/v1/namespaces/default/configmaps"; expect_status "RBAC unauthenticated GET -> 401" 401
http_req GET "$BASE2/api/v1/namespaces/default/configmaps" application/json "" "Bearer viewer-tok"; expect_status "RBAC viewer GET -> 200" 200
http_req POST "$BASE2/api/v1/namespaces/default/configmaps" application/json '{"metadata":{"name":"deny"}}' "Bearer viewer-tok"; expect_status "RBAC viewer POST -> 403" 403
http_req POST "$BASE2/api/v1/namespaces/default/configmaps" application/json '{"metadata":{"name":"allow"}}' "Bearer admin-tok"; expect_status "RBAC admin POST -> 201" 201

echo ""
echo "LIVE CONFORMANCE SUMMARY: $PASS passed, $FAIL failed (total $((PASS + FAIL)))"
[ "$FAIL" -eq 0 ]
