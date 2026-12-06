"""Local repository checks with bounded file reads and actionable findings."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".tox", "dist", "build",
}
MAX_FILE_BYTES = 1_000_000

SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("generic-secret-assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\b"
        r"\s*[:=]\s*['\"][^'\"]{8,}['\"]"
    )),
]


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _iter_files(root: Path, include_hidden: bool = False) -> Iterable[Path]:
    for current, dirs, names in os.walk(root):
        dirs[:] = [
            name for name in dirs
            if name not in SKIP_DIRS and (include_hidden or not name.startswith("."))
        ]
        for name in names:
            path = Path(current) / name
            if not include_hidden and any(part.startswith(".") for part in path.relative_to(root).parts):
                continue
            try:
                if path.is_file() and path.stat().st_size <= MAX_FILE_BYTES:
                    yield path
            except OSError:
                continue


def scan_secrets(root: Path, include_hidden: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for path in _iter_files(root, include_hidden):
        try:
            raw = path.read_bytes()
            if b"\0" in raw:
                continue
            content = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        relative = path.relative_to(root).as_posix()
        for line_number, line in enumerate(content.splitlines(), 1):
            for rule, pattern in SECRET_PATTERNS:
                match = pattern.search(line)
                if match:
                    # Never echo the matched credential into output.
                    findings.append(Finding(
                        rule, "high", relative, line_number,
                        "Possible hard-coded credential detected.",
                        evidence=f"{match.group(0)[:4]}… (redacted)",
                    ))
                    break
    return findings


def scan_workflows(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    workflow_dir = root / ".github" / "workflows"
    if not workflow_dir.is_dir():
        return findings
    for path in sorted(workflow_dir.glob("*.y*ml")):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        relative = path.relative_to(root).as_posix()
        for number, line in enumerate(lines, 1):
            if re.search(r"(?i)^\s*permissions\s*:\s*write-all\s*(?:#.*)?$", line):
                findings.append(Finding(
                    "workflow-write-all", "medium", relative, number,
                    "Workflow grants write-all permissions; prefer minimum required scopes.",
                ))
            if re.search(r"(?i)\bpull_request_target\s*:", line):
                findings.append(Finding(
                    "workflow-pull-request-target", "high", relative, number,
                    "Review pull_request_target carefully; untrusted pull-request code must not receive secrets or write tokens.",
                ))
            if re.search(r"(?i)\bcontents\s*:\s*write\b", line):
                findings.append(Finding(
                    "workflow-content-write", "medium", relative, number,
                    "Workflow has contents: write permission; confirm it is required.",
                ))
    return findings


def scan_repository(path: str | Path, include_hidden: bool = False) -> list[Finding]:
    """Run built-in checks against a repository directory."""
    root = Path(path).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Repository path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Repository path is not a directory: {root}")
    return scan_secrets(root, include_hidden) + scan_workflows(root)
