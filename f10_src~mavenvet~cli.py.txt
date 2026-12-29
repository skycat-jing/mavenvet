"""Command line entry point for mavenvet."""

from __future__ import annotations

import argparse
import os
import sys
import xml.etree.ElementTree as ET
from typing import List, Optional

from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse, sort_findings

TARGET_NAMES = ("pom.xml", "settings.xml")
TARGET_SUFFIXES = (".pom",)
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "target"}


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(files):
                    if name in TARGET_NAMES or name.endswith(TARGET_SUFFIXES):
                        paths.append(os.path.join(root, name))
            continue
        paths.append(target)
    unique: List[str] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mavenvet",
        description=(
            "Static review of Maven pom.xml and settings.xml: plain HTTP repositories, "
            "SNAPSHOT and range versions, plaintext credentials and unverified checksums."
        ),
    )
    parser.add_argument("targets", nargs="*", default=["."], help="pom.xml, settings.xml or a directory (default: current directory)")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument("--list-rules", action="store_true", help="print every rule id and its severity, then exit")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    targets = expand_targets(args.targets)
    if not targets:
        print("mavenvet: no Maven files found", file=sys.stderr)
        return 2

    findings = []
    files_scanned = 0
    for path in targets:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
        except (OSError, UnicodeDecodeError) as exc:
            print(f"mavenvet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            print(f"mavenvet: {path}: invalid XML: {exc}", file=sys.stderr)
            continue
        files_scanned += 1
        for finding in analyse(root):
            finding.source = os.path.basename(path)
            findings.append(finding)

    if files_scanned == 0:
        print("mavenvet: no Maven files could be read", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, files_scanned))
    else:
        print(render_text(findings, files_scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
