#!/bin/bash
# Runs the benchmark suite for one tachyk binary. Usage: runbench.sh <label> <binary> <run-index>
set -u
LABEL=$1
BIN=$2
RUN=$3
OUT=/root/results/$LABEL
mkdir -p $OUT
WORK=$(mktemp -d /root/work.XXXX)
cleanup() {
  pkill -f "$WORK" 2>/dev/null
  sleep 0.5
  pkill -9 -f "$WORK" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

wait_port() { # host port
  for i in $(seq 1 100); do
    if (exec 3<>/dev/tcp/$1/$2) 2>/dev/null; then return 0; fi
    sleep 0.2
  done
  return 1
}

# 1. Native store benchmark, same command as docs/evidence/io-uring-benchmark.md
D=$WORK/store; mkdir -p $D
$BIN serve --listen 127.0.0.1:17443 --data-dir $D > $D/serve.log 2>&1 &
SP=$!
if wait_port 127.0.0.1 17443; then
  $BIN bench --addr 127.0.0.1:17443 --ops 10000 --threads 4 --durable-ops 4000 > $OUT/store-run$RUN.txt 2>&1
else
  echo "serve did not start" > $OUT/store-run$RUN.txt
fi
kill $SP 2>/dev/null; wait $SP 2>/dev/null

# 2. Native pod cold start through the agent (sandbox runtime, UDS)
D=$WORK/agent; mkdir -p $D
$BIN serve --listen unix://$D/api.sock --data-dir $D --scheduler --no-history > $D/serve.log 2>&1 &
SP=$!
for i in $(seq 1 100); do [ -S $D/api.sock ] && break; sleep 0.2; done
$BIN agent --addr unix://$D/api.sock --node bench-node --runtime sandbox --work-dir $D/pods > $D/agent.log 2>&1 &
AP=$!
sleep 2
$BIN --addr unix://$D/api.sock bench-agent --pods 50 --sequential > $OUT/agent-seq-run$RUN.txt 2>&1
$BIN --addr unix://$D/api.sock bench-agent --pods 100 > $OUT/agent-burst-run$RUN.txt 2>&1
kill $AP $SP 2>/dev/null; wait $AP $SP 2>/dev/null
D=$WORK/agentns; mkdir -p $D
$BIN serve --listen unix://$D/api.sock --data-dir $D --scheduler --no-history > $D/serve.log 2>&1 &
SP=$!
for i in $(seq 1 100); do [ -S $D/api.sock ] && break; sleep 0.2; done
$BIN agent --addr unix://$D/api.sock --node bench-node-ns --runtime auto --work-dir $D/pods-ns > $D/agent-ns.log 2>&1 &
AP=$!
sleep 2
$BIN --addr unix://$D/api.sock bench-agent --pods 50 --sequential > $OUT/agentns-seq-run$RUN.txt 2>&1
$BIN --addr unix://$D/api.sock bench-agent --pods 100 > $OUT/agentns-burst-run$RUN.txt 2>&1
kill $AP $SP 2>/dev/null; wait $AP $SP 2>/dev/null

# 3. Kubernetes API create latency over mTLS with RBAC, no agent (pods stay Pending)
D=$WORK/k8s; mkdir -p $D
$BIN cert init --out $D/pki > $D/cert.log 2>&1
$BIN serve --listen 127.0.0.1:17444 --data-dir $D --scheduler --k8s-http 127.0.0.1:6443 --rbac \
  --tls-cert $D/pki/server.crt --tls-key $D/pki/server.key --tls-client-ca $D/pki/ca.crt > $D/serve.log 2>&1 &
SP=$!
if wait_port 127.0.0.1 6443; then
  sleep 1
  python3 /root/k8sbench.py $D/pki create 300 8 bench-create-$RUN > $OUT/k8s-create-run$RUN.json 2>&1
  python3 /root/k8sbench.py $D/pki create 300 1 bench-create-seq-$RUN > $OUT/k8s-create-seq-run$RUN.json 2>&1
  kill $SP 2>/dev/null; wait $SP 2>/dev/null
  wc -c $D/audit.jsonl > $OUT/audit-create-run$RUN.txt 2>&1
else
  echo "k8s serve did not start" > $OUT/k8s-create-run$RUN.json
fi
kill $SP 2>/dev/null; wait $SP 2>/dev/null

# 4. Kubernetes pod lifecycle create -> Succeeded with the agent (linux-ns auto runtime, cached public.ecr.aws busybox)
D=$WORK/life; mkdir -p $D
$BIN cert init --out $D/pki > $D/cert.log 2>&1
$BIN serve --listen 127.0.0.1:17444 --data-dir $D --scheduler --k8s-http 127.0.0.1:6443 --rbac \
  --tls-cert $D/pki/server.crt --tls-key $D/pki/server.key --tls-client-ca $D/pki/ca.crt > $D/serve.log 2>&1 &
SP=$!
if wait_port 127.0.0.1 6443; then
  sleep 1
  python3 /root/uds_mtls_proxy.py $D/agent.sock 127.0.0.1 17444 $D/pki > $D/proxy.log 2>&1 &
  PP=$!
  sleep 1
  mkdir -p $D/pods
  cp -a /root/oci-local $D/pods/oci-cache
  $BIN agent --addr unix://$D/agent.sock --node bench-node --runtime auto --work-dir $D/pods > $D/agent.log 2>&1 &
  AP=$!
  sleep 2
  python3 /root/k8sbench.py $D/pki lifecycle 30 1 bench-life-$RUN > $OUT/k8s-lifecycle-run$RUN.json 2>&1
  grep -c "stage=image_pull" $D/agent.log > $OUT/lifecycle-pulls-run$RUN.txt 2>&1
  cp $D/agent.log $OUT/lifecycle-agent-run$RUN.log
  kill $AP $PP 2>/dev/null; wait $AP 2>/dev/null
else
  echo "k8s serve did not start" > $OUT/k8s-lifecycle-run$RUN.json
fi
kill $SP 2>/dev/null; wait $SP 2>/dev/null
echo "done $LABEL run $RUN"
