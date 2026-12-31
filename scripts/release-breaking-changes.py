#!/usr/bin/env python3
"""Extract breaking changes for a release from the changelog."""
import os
import sys
from pathlib import Path

tag = sys.argv[1] if len(sys.argv) > 1 else os.environ["GITHUB_REF_NAME"]
version = tag.removeprefix("v")
lines = Path("CHANGELOG.md").read_text(encoding="utf-8").splitlines()

def release_section(prefix):
    out = []
    active = False
    found = False
    for line in lines:
        if line.startswith("## ["):
            if active:
                break
            active = line.startswith(prefix)
            found = found or active
            continue
        if active:
            out.append(line)
    return out if found else None

section = release_section(f"## [{version}]")
if section is None:
    section = release_section("## [Unreleased]") or []

breaking = []
active = False
for line in section:
    if line.startswith("### "):
        active = line.strip().lower() == "### breaking changes"
        continue
    if active:
        breaking.append(line)

content = "\n".join(breaking).strip()
if content:
    print("## Breaking changes\n")
    print(content)
