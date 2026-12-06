"""Command-line interface for RepoSentinel."""

from __future__ import annotations

import argparse
import json
import sys

from .scanner import scan_repository


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reposentinel",
        description="Scan a local repository for common secret leaks and risky CI settings.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Repository directory (default: current directory).")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument(
        "--exclude-hidden", action="store_true",
        help="Skip hidden files and directories (not recommended for secret scanning).",
    )
    parser.add_argument("--fail-on", choices=("high", "medium", "low"), default="high",
                        help="Minimum severity that produces exit code 1 (default: high).")
    return parser


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings = scan_repository(args.path, include_hidden=not args.exclude_hidden)
    except (OSError, ValueError) as exc:
        print(f"reposentinel: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({
            "path": args.path,
            "findings": [finding.to_dict() for finding in findings],
            "summary": {
                severity: sum(item.severity == severity for item in findings)
                for severity in ("high", "medium", "low")
            },
        }, indent=2))
    else:
        print(f"RepoSentinel: {len(findings)} finding(s)")
        for item in findings:
            print(f"{item.severity.upper():6} {item.rule} {item.path}:{item.line} — {item.message}")
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[item.severity] >= threshold for item in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
