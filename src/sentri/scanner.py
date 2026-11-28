"""Core scanning engine: walks files, applies rules, produces findings."""

from __future__ import annotations

import fnmatch
import os
import re
import sys
from dataclasses import dataclass, field

from .rules import ALL_RULES, DEFAULT_IGNORED_BASENAMES, PLACEHOLDER_MARKERS, Rule

MAX_FILE_BYTES = 1_000_000  # skip huge/binary blobs

DEFAULT_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".mypy_cache", ".pytest_cache", "dist", "build", ".tox", ".idea", ".vscode",
}

DEFAULT_EXCLUDE_GLOBS = (
    "*.lock", "*.min.js", "*.map", "*.svg", "*.png", "*.jpg", "*.jpeg",
    "*.gif", "*.ico", "*.woff", "*.woff2", "*.ttf", "*.eot", "*.zip",
    "*.gz", "*.tar", "*.pdf", "*.class", "*.jar", "*.pyc", "*.so", "*.dylib",
    "*.exe", "*.dll", "*.bin", "*.db", "*.sqlite",
)

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    rule_id: str
    severity: str
    description: str
    path: str
    line: int
    column: int
    snippet: str  # redacted matched text
    remediation: str

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "description": self.description,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "remediation": self.remediation,
        }


@dataclass
class ScanResult:
    root: str
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

    def worst_severity(self) -> str | None:
        if not self.findings:
            return None
        return min((f.severity for f in self.findings), key=lambda s: SEVERITY_ORDER.get(s, 9))

    def filtered(self, min_severity: str) -> list[Finding]:
        floor = SEVERITY_ORDER.get(min_severity.lower(), 1)
        return [f for f in self.findings if SEVERITY_ORDER.get(f.severity, 9) <= floor]


def _is_ignored_basename(name: str) -> bool:
    lower = name.lower()
    return any(marker in lower for marker in DEFAULT_IGNORED_BASENAMES)


def iter_files(root: str, extra_skip_dirs: set[str] | None = None,
               extra_excludes: tuple[str, ...] = ()) -> "os.PathLike[str]":
    skip_dirs = DEFAULT_SKIP_DIRS | (extra_skip_dirs or set())
    excludes = DEFAULT_EXCLUDE_GLOBS + extra_excludes
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in skip_dirs and not d.endswith(".egg-info")]
        for fname in filenames:
            if _is_ignored_basename(fname):
                continue
            if any(fnmatch.fnmatch(fname.lower(), pat) for pat in excludes):
                continue
            yield os.path.join(dirpath, fname)


def redact(rule: Rule, line: str, match: re.Match[str]) -> str:
    """Return a redacted version of the matched text for display."""
    text = match.group(0)
    if rule.redact_group:
        secret = match.group(rule.redact_group)
        if secret:
            keep = min(4, max(len(secret) - 4, 0))
            text = text.replace(secret, secret[:keep] + "..." if keep else "...")
    # Always cap snippet length so tokens never fully leak in reports.
    if len(text) > 24:
        text = text[:12] + "..." + text[-6:]
    return text.strip()


def is_placeholder(line: str) -> bool:
    low = line.lower()
    return any(marker in low for marker in PLACEHOLDER_MARKERS)


def scan_file(path: str, relpath: str, rules: tuple[Rule, ...]) -> list[Finding]:
    findings: list[Finding] = []
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return findings
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, start=1):
                for rule in rules:
                    for match in rule.pattern.finditer(line):
                        if is_placeholder(line):
                            continue
                        col = match.start() + 1
                        snippet = redact(rule, line, match)
                        findings.append(Finding(
                            rule_id=rule.id,
                            severity=rule.severity,
                            description=rule.description,
                            path=relpath,
                            line=lineno,
                            column=col,
                            snippet=snippet,
                            remediation=rule.remediation,
                        ))
    except OSError:
        pass
    return findings


def read_sentriignore(root: str) -> tuple[str, ...]:
    """Load ignore globs from <root>/.sentriignore (one glob per line, # comments)."""
    ignore_file = os.path.join(root, ".sentriignore")
    globs: list[str] = []
    try:
        with open(ignore_file, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if line and not line.startswith("#"):
                    globs.append(line)
    except OSError:
        pass
    return tuple(globs)


def scan(root: str, extra_skip_dirs: set[str] | None = None,
         extra_excludes: tuple[str, ...] = ()) -> ScanResult:
    root = os.path.abspath(root)
    result = ScanResult(root=root)
    ignore_globs = read_sentriignore(root)
    for path in iter_files(root, extra_skip_dirs, extra_excludes):
        relpath = os.path.relpath(path, root).replace(os.sep, "/")
        if any(fnmatch.fnmatch(relpath, g) or fnmatch.fnmatch(os.path.basename(relpath), g)
               for g in ignore_globs):
            continue
        result.files_scanned += 1
        result.findings.extend(scan_file(path, relpath, ALL_RULES))
    result.findings.sort(key=lambda f: (f.path, f.line, f.column))
    return result
