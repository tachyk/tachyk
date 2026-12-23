# Module Spec: Container Runtime & Node Agent (`tachyk-agent`)

## 1. Goal & Target Metrics
- **Scope:** Event-driven, portable node agent for `tachyk`. It registers the host (CPU/RAM) with the control plane (`tachyk serve`), sends heartbeats, picks up pods scheduled to this node via `Watch`, runs them isolated, reports the real pod lifecycle (`Scheduled -> Starting -> Running -> Succeeded | Failed`) and on deletion/eviction terminates all child processes cleanly (0 zombies/orphans).
- **Target latency (p50 / p99):**
  - End-to-end cold start (`Put -> Scheduled -> Agent Spawn -> Running -> Succeeded`): p50 < 10 ms (sandbox) / < 25 ms (Linux namespaces), p99 < 50 ms.
- **Target throughput:** >= 100 pods/s in a 100-pod concurrent burst (live scheduler + node agent over UDS & TCP).
- **Memory budget (RAM):** Node agent steady-state `VmRSS` < 30 MiB (including `mimalloc`), no polling when idle.

## 2. Hot Path (In-Memory & Event-Driven)
- **Data structures & memory layout:**
  - `HashMap<String, RunningPodHandle>` (key = `pods/<ns>/<name>`) tracks active pod tasks, cancellation tokens (`tokio::sync::watch`), child PIDs/process groups and restart counters.
  - Event-driven watch loop on `pods/` over the binary `tachyk-api` client (UDS or TCP), no polling.
  - An initial `ListPrefix("pods/")` scan at startup and after every `WatchError::Lagged` event guarantees full convergence.
- **Concurrency / locking:**
  - One central event/reconcile loop per agent owns the pod map; each started pod runs in its own lightweight Tokio task that reports status updates to `tachyk serve` over its own client connection or a serialized writer.
  - A separate heartbeat task updates `nodes/<name>` periodically (e.g. every 5 s) with `ready = true`, host capacity and runtime metadata labels (`tachyk.io/runtime`, `tachyk.io/isolation`, `tachyk.io/cgroups-v2`).
- **Pod lifecycle state machine:**
  - `Pending` (created by the user) -> `Scheduled` (bound to this node by the scheduler) -> `Starting` (agent prepares workdir/env/runtime) -> `Running` (process up, PID + `started_at_ms` reported) -> `Succeeded` (exit code 0) or `Failed` (exit code != 0 or spawn error).
  - `RestartPolicy`:
    - `Never`: terminal on exit (0 -> `Succeeded`, != 0 -> `Failed`).
    - `OnFailure`: restarts on exit != 0 (bounded backoff, `restarts += 1`); exit 0 ends as `Succeeded`.
    - `Always`: restarts after every exit (as long as the pod is not deleted/evicted).
  - **Graceful termination (deletion / eviction / shutdown):**
    - Sends `SIGTERM` to the whole process group (`-pgid`), waits for the grace timeout (default 2 s, configurable), then sends `SIGKILL` to `-pgid` and always reaps the child (`wait()`). 0 zombies/orphans.

## 3. Portable Runtime Probing & Fallback Chain (runs anywhere, including unprivileged)
At startup `RuntimeCapabilities::probe()` checks host capabilities non-fatally and, with `--runtime auto`, picks the strongest backend that works:
1. **`oci` (`crun` / `runc`):** If `crun` or `runc` is on `PATH` and executable, the agent generates a minimal OCI bundle (`config.json` + rootfs bind/workdir) and starts/stops containers through the OCI CLI.
2. **`linux-ns` (unprivileged Linux namespaces via `unshare`):** If `unshare -r -p -f --mount-proc` (user + PID + UTS + IPC namespaces) passes a test run, the agent starts pods in their own Linux namespaces with a per-pod workdir, sanitized environment, `setrlimit` (`RLIMIT_AS` / `RLIMIT_NOFILE`), `PR_SET_PDEATHSIG(SIGKILL)`, its own process group (`setsid`) and stdout/stderr log capture.
3. **`sandbox` (portable isolated process sandbox fallback):** Works anywhere (unprivileged containers, seccomp, macOS/Linux): dedicated per-pod working directory, sanitized environment variables, `setrlimit` memory/FD caps, `PR_SET_PDEATHSIG(SIGKILL)` on Linux (no orphaned children when the agent gets `SIGKILL`), its own process group for full process tree cleanup, and stdout/stderr log capture (`stdout.log`, `stderr.log`).
- **Best-effort cgroups v2:** Checks whether `/sys/fs/cgroup` is writable; without permissions it falls back cleanly, no error.

## 4. Crash Recovery
- **Agent `SIGKILL`:** With `PR_SET_PDEATHSIG(SIGKILL)` in the `pre_exec` hook, the Linux kernel kills running pod child processes as soon as the agent dies (no orphaned background processes).
- **Agent restart:** On reconnect the agent fetches `ListPrefix("pods/")`, finds pods bound to this node in `Scheduled` / `Starting` / `Running` (whose old PID is gone), restarts them (or reconciles their state) and reports the current status transitions to `tachyk serve`.

## 5. Interfaces & CLI (`tachyk`)
- **New crate `crates/tachyk-agent`:**
  - `runtime.rs`: `RuntimeBackendKind` (`Oci`, `LinuxNs`, `Sandbox`), `RuntimeMode` (`Auto`, `Oci`, `LinuxNs`, `Sandbox`), `RuntimeCapabilities::probe()`, `detect_host_resources()`, `spawn_pod_process()`, `terminate_process_group()`.
  - `lib.rs`: `AgentConfig`, `NodeAgent`, `NodeAgent::run(shutdown)`, event-driven watch + reconcile + heartbeat + pod lifecycle runner.
- **Extensions in `tachyk-scheduler::model` (100% backward compatible):**
  - `PodPhase::{Starting, Succeeded}`, `RestartPolicy::{Never, OnFailure, Always}`, `PodRuntimeSpec`, `PodRuntimeStatus`.
- **CLI commands (`tachyk-cli`):**
  - `tachyk agent --addr <uds|tcp> --node <name> [--cpu-m <n>] [--mem-mib <n>] [--runtime auto|sandbox|linux-ns|oci] [--work-dir <dir>] [--heartbeat-ms <ms>]`
  - `tachyk pod create <name> ... [--cmd <bin>] [--arg <arg>]... [--env K=V]... [--restart never|on-failure|always]`
  - `tachyk bench-agent --addr <uds|tcp> [--pods 100] [--runtime auto|sandbox|linux-ns|oci]`

## 6. Tests & Acceptance Criteria
- **E2E & hardening tests (`crates/tachyk-agent/tests/agent_e2e.rs`):**
  1. Full pod lifecycle: `Pending -> Scheduled -> Starting -> Running -> Succeeded` with exit code 0 & log capture.
  2. Failing pod + `RestartPolicy::OnFailure` (restart counter increments, ends in `Succeeded` once it passes).
  3. Pod deletion / eviction stops a long-running process cleanly (`SIGTERM -> SIGKILL`), verifies 0 orphaned children.
  4. 100-pod concurrent burst (live `Scheduler` + `NodeAgent` over `tachyk-api`).
  5. Watch lag resync recovery.
  6. Runtime capability probe & graceful fallback without panics.
  7. Agent `SIGKILL` recovery (children die with the agent, restart reconciles remaining pods).
- **Required checks:** `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace` (100% passing), `ps aux` (0 leftover processes).
- **Benchmark:** Real release-build measurements (1-pod sequential & 100-pod concurrent burst over UDS & TCP, p50/p95/p99, pods/s, agent+server `VmRSS`) in `./benchmarks/2026-12-23-node-agent.md`.
