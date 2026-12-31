Name: tachyk
Version: 0.5.1
Release: 1
Summary: RAM-first, Kubernetes-compatible container orchestrator
License: Apache-2.0
URL: https://tachyk.dev
BuildArch: %{_arch}

%description
tachyk stores cluster state in memory, persists it with an asynchronous
write-ahead log, and serves a Kubernetes-compatible HTTP API.

%files
/usr/bin/tachyk
/usr/lib/systemd/system/tachyk.service
/usr/share/doc/tachyk/LICENSE
/usr/share/doc/tachyk/README.md
