#!/usr/bin/env python3
"""Run actionlint on every workflow, including GitHub self-repository references.

actionlint 1.7.12 does not recognize the official $/... syntax. Valid references
are rewritten only in a stream passed to actionlint, as equivalent ./... paths,
so actionlint still checks the referenced action metadata and inputs. Workflow
files on disk are not modified.
"""
import os
import subprocess
import sys
from pathlib import Path


def parse_uses(content: str):
    text = content.lstrip()
    prefix_len = len(content) - len(text)
    if text.startswith("- "):
        rest = text[1:].lstrip()
        prefix_len += len(text) - len(rest)
        text = rest
    if not text.startswith("uses:"):
        return None
    rest = text[len("uses:"):]
    prefix_len += len("uses:") + len(rest) - len(rest.lstrip())
    rest = rest.lstrip()
    prefix = content[:prefix_len]
    quote = ""
    if rest[:1] in ("'", '"'):
        quote = rest[0]
        rest = rest[1:]
    if not rest.startswith("$/"):
        return None
    end = 0
    while end < len(rest) and not rest[end].isspace() and rest[end] != quote:
        end += 1
    value = rest[:end]
    suffix = rest[end:]
    if quote:
        if not suffix.startswith(quote):
            return {"prefix": prefix, "quote": "", "value": "$/invalid value", "suffix": ""}
        suffix = suffix[1:]
    if suffix.strip() and not suffix.lstrip().startswith("#"):
        return {"prefix": prefix, "quote": "", "value": "$/invalid value", "suffix": ""}
    return {"prefix": prefix, "quote": quote, "value": value, "suffix": suffix}


def normalize(root: Path, path: Path, text: str) -> tuple[str, bool]:
    output = []
    changed = False
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        content = line.rstrip(chr(13) + chr(10))
        ending = line[len(content):]
        match = parse_uses(content)
        if match:
            value = match["value"]
            relative = value[2:]
            parts = relative.split("/")
            allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
            if any(not p or p in (".", "..") or not set(p) <= allowed for p in parts):
                raise ValueError(f"{path}:{number}: invalid self-repository reference: {value}")
            target = root.joinpath(*parts)
            resolved = target.resolve()
            if not resolved.is_relative_to(root.resolve()):
                raise ValueError(f"{path}:{number}: self-repository reference leaves the repository: {value}")
            is_action = any((target / name).is_file() for name in ("action.yml", "action.yaml"))
            is_workflow = (
                len(parts) == 3
                and parts[:2] == [".github", "workflows"]
                and target.suffix in (".yml", ".yaml")
                and target.is_file()
            )
            if not (is_action or is_workflow):
                raise ValueError(f"{path}:{number}: self-repository reference does not exist: {value}")
            quote = match['quote']
            line = match['prefix'] + quote + './' + relative + quote + match['suffix'] + ending
            changed = True
        output.append(line)
    return "".join(output), changed


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    actionlint = os.environ.get("ACTIONLINT", "actionlint")
    workflows = sorted(
        p for p in (root / ".github" / "workflows").iterdir()
        if p.is_file() and p.suffix in (".yml", ".yaml") and not p.name.startswith(".")
    )
    if not workflows:
        print("No workflows found", file=sys.stderr)
        return 1

    direct = []
    translated = []
    try:
        for path in workflows:
            relative = path.relative_to(root)
            text, changed = normalize(root, relative, path.read_text(encoding="utf-8"))
            if changed:
                translated.append((str(relative), text))
            else:
                direct.append(str(relative))
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1

    status = 0
    if direct:
        result = subprocess.run([actionlint, "--", *direct], cwd=root)
        status = status or result.returncode
    for relative, text in translated:
        result = subprocess.run(
            [
                actionlint,
                "-config-file", ".github/actionlint.yaml",
                "-stdin-filename", relative,
                "-",
            ],
            cwd=root,
            input=text,
            text=True,
        )
        status = status or result.returncode
    return 1 if status else 0


if __name__ == "__main__":
    sys.exit(main())
