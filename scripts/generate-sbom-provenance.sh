#!/usr/bin/env bash
# Generate a CycloneDX 1.5 SBOM and an in-toto SLSA v1.0 provenance statement
# for a tachyk release.
#
# Usage: scripts/generate-sbom-provenance.sh [options] [artifact...]
#
#   --out-dir DIR     Directory for the generated files (default: current directory)
#   --version VER     Release version used in output names (default: workspace version,
#                     a leading "v" is stripped)
#   --commit SHA      Source commit recorded in the provenance (default: git HEAD)
#   --builder-id ID   SLSA builder id (default: derived from GitHub Actions env or "local")
#
# Outputs:
#   tachyk-<version>.cdx.json       CycloneDX 1.5 JSON SBOM of all workspace crates and
#                                   locked third-party dependencies
#   tachyk-<version>.intoto.jsonl   in-toto Statement v1 with a SLSA provenance v1 predicate
#                                   whose subjects are the SHA-256 digests of the artifacts
#
# Requires: cargo, python3, sha256sum, git (optional). Set SOURCE_DATE_EPOCH for a
# reproducible timestamp.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out_dir="."
version=""
commit=""
builder_id=""

while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir) out_dir="$2"; shift 2 ;;
    --version) version="$2"; shift 2 ;;
    --commit) commit="$2"; shift 2 ;;
    --builder-id) builder_id="$2"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    --) shift; break ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done

for tool in cargo python3 sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing required tool: $tool" >&2; exit 1; }
done

for f in "$@"; do
  [ -f "$f" ] || { echo "artifact not found: $f" >&2; exit 1; }
done

mkdir -p "$out_dir"
meta="$(mktemp)"
sums="$(mktemp)"
trap 'rm -f "$meta" "$sums"' EXIT

(cd "$root" && cargo metadata --locked --format-version 1) > "$meta"

if [ -z "$version" ]; then
  version="$(python3 -c 'import json,sys
m=json.load(open(sys.argv[1]))
ids=set(m["workspace_members"])
print(next(p["version"] for p in m["packages"] if p["id"] in ids))' "$meta")"
fi
version="${version#v}"

if [ -z "$commit" ]; then
  commit="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
fi
repo_uri="$(git -C "$root" remote get-url origin 2>/dev/null || true)"
repo_uri="${repo_uri%.git}"
case "$repo_uri" in
  git@github.com:*) repo_uri="https://github.com/${repo_uri#git@github.com:}" ;;
esac
[ -n "$repo_uri" ] || repo_uri="https://github.com/tachyk/tachyk"

if [ -z "$builder_id" ]; then
  if [ -n "${GITHUB_WORKFLOW_REF:-}" ]; then
    # e.g. owner/repo/.github/workflows/release.yml@refs/tags/v0.3.0
    builder_id="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_WORKFLOW_REF}"
  elif [ -n "${GITHUB_REPOSITORY:-}" ]; then
    builder_id="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY}/.github/workflows/release.yml"
  else
    builder_id="https://tachyk.dev/builders/local"
  fi
fi

if [ "$#" -gt 0 ]; then
  sha256sum "$@" > "$sums"
fi

sbom="$out_dir/tachyk-${version}.cdx.json"
prov="$out_dir/tachyk-${version}.intoto.jsonl"

SBOM_OUT="$sbom" PROV_OUT="$prov" VERSION="$version" COMMIT="$commit" REPO_URI="$repo_uri" \
BUILDER_ID="$builder_id" SUMS="$sums" ROOT="$root" LOCK="$root/Cargo.lock" \
python3 - "$meta" <<'PY'
import datetime
import hashlib
import json
import os
import sys
import uuid

meta = json.load(open(sys.argv[1]))
version = os.environ["VERSION"]
commit = os.environ["COMMIT"]
repo_uri = os.environ["REPO_URI"]
root = os.environ["ROOT"]

epoch = os.environ.get("SOURCE_DATE_EPOCH")
now = datetime.datetime.fromtimestamp(
    int(epoch) if epoch else datetime.datetime.now(datetime.timezone.utc).timestamp(),
    datetime.timezone.utc,
)
timestamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")

# Checksums of registry crates live in Cargo.lock.
checksums = {}
try:
    name = ver = None
    for line in open(os.environ["LOCK"], encoding="utf-8"):
        line = line.strip()
        if line == "[[package]]":
            name = ver = None
        elif line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = "):
            ver = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("checksum = ") and name and ver:
            checksums[(name, ver)] = line.split("=", 1)[1].strip().strip('"')
except OSError:
    pass

workspace = set(meta["workspace_members"])
packages = {p["id"]: p for p in meta["packages"]}


def purl(p):
    base = "pkg:cargo/%s@%s" % (p["name"], p["version"])
    return base


def ref(p):
    if p["id"] in workspace:
        rel = os.path.relpath(os.path.dirname(p["manifest_path"]), root)
        return "%s#%s" % (purl(p), rel)
    return purl(p)


def licenses(p):
    lic = p.get("license")
    if lic:
        expr = lic.replace("/", " OR ")
        return [{"expression": " ".join(expr.split())}]
    if p.get("license_file"):
        return [{"license": {"name": os.path.basename(p["license_file"])}}]
    return None


def component(p, kind):
    c = {
        "type": kind,
        "bom-ref": ref(p),
        "name": p["name"],
        "version": p["version"],
        "purl": purl(p),
    }
    lic = licenses(p)
    if lic:
        c["licenses"] = lic
    ck = checksums.get((p["name"], p["version"]))
    if ck and p.get("source"):
        c["hashes"] = [{"alg": "SHA-256", "content": ck}]
    if p.get("description"):
        c["description"] = p["description"]
    if p.get("repository"):
        c["externalReferences"] = [{"type": "vcs", "url": p["repository"]}]
    if p["id"] in workspace:
        c["properties"] = [
            {"name": "tachyk:workspace-path", "value": os.path.relpath(os.path.dirname(p["manifest_path"]), root)}
        ]
    return c


members = sorted((packages[i] for i in workspace), key=lambda p: p["name"])
primary = next((p for p in members if p["name"] == "tachyk-cli"), members[0])

components = [component(p, "library") for p in members]
third_party = sorted(
    (p for p in meta["packages"] if p["id"] not in workspace),
    key=lambda p: (p["name"], p["version"]),
)
components.extend(component(p, "library") for p in third_party)

refs = {p["id"]: ref(p) for p in meta["packages"]}
dependencies = []
if meta.get("resolve"):
    for node in meta["resolve"]["nodes"]:
        if node["id"] not in refs:
            continue
        deps = sorted({refs[d["pkg"]] for d in node["deps"] if d["pkg"] in refs})
        dependencies.append({"ref": refs[node["id"]], "dependsOn": deps})
dependencies.sort(key=lambda d: d["ref"])

root_component = component(primary, "application")
root_component["name"] = "tachyk"
root_component["bom-ref"] = "pkg:cargo/tachyk@%s" % version
root_component["purl"] = "pkg:cargo/tachyk@%s" % version
root_component["properties"] = [{"name": "tachyk:binary-crate", "value": primary["name"]}]
dependencies.append(
    {"ref": root_component["bom-ref"], "dependsOn": sorted(refs[p["id"]] for p in members)}
)
dependencies.sort(key=lambda d: d["ref"])

seed = "%s@%s+%s" % (repo_uri, version, commit)
serial = uuid.uuid5(uuid.NAMESPACE_URL, seed)

sbom = {
    "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:%s" % serial,
    "version": 1,
    "metadata": {
        "timestamp": timestamp,
        "tools": {
            "components": [
                {"type": "application", "name": "tachyk generate-sbom-provenance", "version": version}
            ]
        },
        "component": root_component,
        "properties": [
            {"name": "tachyk:git-commit", "value": commit},
            {"name": "tachyk:source-repository", "value": repo_uri},
        ],
    },
    "components": components,
    "dependencies": dependencies,
}
with open(os.environ["SBOM_OUT"], "w", encoding="utf-8") as fh:
    json.dump(sbom, fh, indent=2, sort_keys=False)
    fh.write("\n")

subjects = []
for line in open(os.environ["SUMS"], encoding="utf-8"):
    digest, path = line.rstrip("\n").split("  ", 1)
    path = path.lstrip("*")
    subjects.append({"name": os.path.basename(path), "digest": {"sha256": digest}})
subjects.append(
    {
        "name": os.path.basename(os.environ["SBOM_OUT"]),
        "digest": {"sha256": hashlib.sha256(open(os.environ["SBOM_OUT"], "rb").read()).hexdigest()},
    }
)
subjects.sort(key=lambda s: s["name"])

external = {
    "version": version,
    "artifacts": [s["name"] for s in subjects if not s["name"].endswith(".cdx.json")],
}
internal = {"locked": True, "profile": "release"}
for key, env in (
    ("github.runId", "GITHUB_RUN_ID"),
    ("github.runAttempt", "GITHUB_RUN_ATTEMPT"),
    ("github.ref", "GITHUB_REF"),
    ("runner.os", "RUNNER_OS"),
    ("runner.arch", "RUNNER_ARCH"),
):
    if os.environ.get(env):
        internal[key] = os.environ[env]

statement = {
    "_type": "https://in-toto.io/Statement/v1",
    "subject": subjects,
    "predicateType": "https://slsa.dev/provenance/v1",
    "predicate": {
        "buildDefinition": {
            "buildType": "https://tachyk.dev/release/cargo-build/v1",
            "externalParameters": external,
            "internalParameters": internal,
            "resolvedDependencies": [
                {
                    "uri": "git+%s@%s" % (repo_uri, os.environ.get("GITHUB_REF", commit)),
                    "digest": {"gitCommit": commit},
                }
            ],
        },
        "runDetails": {
            "builder": {"id": os.environ["BUILDER_ID"]},
            "metadata": {"invocationId": os.environ.get("GITHUB_RUN_ID", "local"), "finishedOn": timestamp},
        },
    },
}
with open(os.environ["PROV_OUT"], "w", encoding="utf-8") as fh:
    fh.write(json.dumps(statement, separators=(",", ":"), sort_keys=True))
    fh.write("\n")

print("sbom: %d workspace crates, %d third-party packages" % (len(members), len(third_party)))
print("provenance: %d subject(s)" % len(subjects))
PY

# Validate the generated documents.
python3 - "$sbom" "$prov" <<'PY'
import json
import sys

sbom = json.load(open(sys.argv[1], encoding="utf-8"))
assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.5", "not a CycloneDX 1.5 SBOM"
assert sbom["components"], "SBOM component list is empty"
for c in sbom["components"]:
    assert c["purl"].startswith("pkg:cargo/"), c
lines = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8") if l.strip()]
assert len(lines) == 1, "expected one provenance statement"
st = lines[0]
assert st["_type"] == "https://in-toto.io/Statement/v1"
assert st["predicateType"] == "https://slsa.dev/provenance/v1"
assert st["subject"] and all(len(s["digest"]["sha256"]) == 64 for s in st["subject"])
assert st["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"]
PY

echo "wrote $sbom"
echo "wrote $prov"
