"""Compile every top-level .yar file of the repo (the files the tools download) and list what is inside.

Run by .github/workflows/rules.yml on every push. Exit code 1 when a file does not compile.
"""
import re
import sys
from pathlib import Path

import yara

ROOT = Path(__file__).resolve().parent.parent
RULE_RE = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)

failed = 0
summary = ["| File | Rules | Result |", "|---|---:|---|"]
for path in sorted(ROOT.glob("*.yar")) + sorted(ROOT.glob("*.yara")):
    text = path.read_text(encoding="utf-8", errors="replace")
    names = RULE_RE.findall(text)
    duplicates = sorted({name for name in names if names.count(name) > 1})
    try:
        yara.compile(filepath=str(path))
        result = "compiles"
    except yara.Error as exc:
        failed += 1
        result = "**does not compile**: {0}".format(str(exc).replace(str(ROOT), "").strip("/\\"))
    if duplicates:
        result += " (duplicate names: {0})".format(", ".join(duplicates))
    print("{0}: {1} rules, {2}".format(path.name, len(names), result))
    summary.append("| `{0}` | {1} | {2} |".format(path.name, len(names), result))

step_summary = __import__("os").environ.get("GITHUB_STEP_SUMMARY")
if step_summary:
    with open(step_summary, "a", encoding="utf-8") as handle:
        handle.write("\n".join(summary) + "\n")
sys.exit(1 if failed else 0)
