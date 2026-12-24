#!/usr/bin/env python3
"""Validate RangeLink's public guides and their local Markdown links."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[1]

REQUIRED_DOCUMENTS = (
    "README.md",
    "README.ko.md",
    "LICENSE",
    "docs/1-firmware.md",
    "docs/1-firmware.ko.md",
    "docs/2-smartthings.md",
    "docs/2-smartthings.ko.md",
    "docs/3-android.md",
    "docs/3-android.ko.md",
)

MARKDOWN_LINK = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")


def local_link_target(source: Path, raw_target: str) -> Path | None:
    target = raw_target.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]
    if target.startswith(("http://", "https://", "mailto:", "tel:")):
        return None
    target = unquote(target.split("#", 1)[0].split("?", 1)[0])
    if not target:
        return None
    path = Path(target)
    return path if path.is_absolute() else source.parent / path


def main() -> int:
    failures = [
        f"missing required document: {relative}"
        for relative in REQUIRED_DOCUMENTS
        if not (ROOT / relative).is_file()
    ]
    sources = sorted({*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")})
    for source in sources:
        text = source.read_text(encoding="utf-8")
        for match in MARKDOWN_LINK.finditer(text):
            target = local_link_target(source, match.group(1))
            if target is not None and not target.resolve().exists():
                line = text.count("\n", 0, match.start()) + 1
                failures.append(
                    f"broken local link in {source.relative_to(ROOT)}:{line}: {match.group(1)}"
                )

    if failures:
        for failure in failures:
            print(f"[FAIL] {failure}")
        print(f"RangeLink documentation checks: FAIL ({len(failures)} findings)")
        return 1
    print(
        "RangeLink documentation checks: PASS "
        f"({len(REQUIRED_DOCUMENTS)} required documents, local links valid)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
