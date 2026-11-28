"""Rule definitions for sentri.

Each rule is a compiled regex with metadata describing what it detects,
its severity, and a remediation hint.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Pattern


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    severity: str  # "low" | "medium" | "high"
    pattern: Pattern[str]
    remediation: str
    # Groups that should be redacted before printing a finding.
    redact_group: int | None = None
    # Match must not be followed by a placeholder-looking suffix, e.g. <your-key>.
    placeholder_follow: bool = field(default=False)


AWS_ACCESS_KEY_ID = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
AWS_SECRET_KEY = re.compile(
    r"""(?i)aws(.{0,20})?['"][0-9a-zA-Z/+]{40}['"]"""
)
PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
)
GITHUB_PAT = re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b")
SLACK_TOKEN = re.compile(r"\b(xox[baprs]-[0-9a-zA-Z-]{10,})\b")
GENERIC_API_KEY = re.compile(
    r"""(?i)(?:api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[:=]\s*['"]([0-9a-zA-Z\-_.]{16,})['"]""",
)
HARDCODED_PASSWORD = re.compile(
    r"""(?i)(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"\s]{8,})['"]"""
)
JWT = re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")

DANGEROUS_CALLS = {
    "python-eval": re.compile(r"(?<!\.)\beval\s*\("),
    "python-exec": re.compile(r"(?<!\.)\bexec\s*\("),
    "pickle-loads": re.compile(r"\bpickle\.loads?\s*\("),
    "yaml-unsafe-load": re.compile(r"\byaml\.load\s*\((?![^)]*Loader)"),
    "md5-sha1": re.compile(r"(?i)\bhashlib\.(?:md5|sha1)\s*\("),
    "random-for-crypto": re.compile(r"\brandom\.(?:random|randint|choice)\s*\("),
}

INSECURE_TLS = re.compile(
    r"""(?i)(verify_ssl\s*=\s*False|verify\s*=\s*False|ssl_verify\s*=\s*False|InsecureRequestWarning|CERT_NONE)"""
)
SQL_FSTRING = re.compile(
    r"""(?:execute|executemany|executescript)\s*\(\s*f['"](?:[^'"]*)['"]"""
)
SHELL_TRUE = re.compile(r"(?i)shell\s*=\s*True")

SECRET_RULES: tuple[Rule, ...] = (
    Rule(
        id="SECRET/aws-access-key-id",
        description="AWS access key id literal",
        severity="high",
        pattern=AWS_ACCESS_KEY_ID,
        remediation="Revoke the key in IAM and load credentials from the environment or a secret manager.",
        redact_group=1,
    ),
    Rule(
        id="SECRET/aws-secret-key",
        description="Likely AWS secret access key",
        severity="high",
        pattern=AWS_SECRET_KEY,
        remediation="Revoke the key and load credentials from the environment or a secret manager.",
    ),
    Rule(
        id="SECRET/private-key-block",
        description="Embedded private key",
        severity="high",
        pattern=PRIVATE_KEY_BLOCK,
        remediation="Remove the key, rotate it if it was ever committed, and reference it by path or env var.",
    ),
    Rule(
        id="SECRET/github-token",
        description="GitHub personal access token",
        severity="high",
        pattern=GITHUB_PAT,
        remediation="Revoke the token at github.com/settings/tokens and use a scoped token from the environment.",
        redact_group=1,
    ),
    Rule(
        id="SECRET/slack-token",
        description="Slack token",
        severity="high",
        pattern=SLACK_TOKEN,
        remediation="Revoke the token and read it from the environment.",
        redact_group=1,
    ),
    Rule(
        id="SECRET/generic-api-key",
        description="Hardcoded API key assignment",
        severity="high",
        pattern=GENERIC_API_KEY,
        remediation="Load the key from an environment variable or a secrets manager.",
        redact_group=1,
    ),
    Rule(
        id="SECRET/hardcoded-password",
        description="Hardcoded password literal",
        severity="high",
        pattern=HARDCODED_PASSWORD,
        remediation="Load passwords from the environment or a secrets manager; never commit them.",
        redact_group=1,
    ),
    Rule(
        id="SECRET/jwt",
        description="Hardcoded JSON Web Token",
        severity="medium",
        pattern=JWT,
        remediation="JWTs are credentials - remove the literal and fetch tokens at runtime.",
        redact_group=1,
    ),
)

CODE_RULES: tuple[Rule, ...] = (
    Rule(
        id="CODE/eval-call",
        description="Use of eval()",
        severity="high",
        pattern=DANGEROUS_CALLS["python-eval"],
        remediation="eval on untrusted input is remote code execution. Parse or validate instead.",
    ),
    Rule(
        id="CODE/exec-call",
        description="Use of exec()",
        severity="high",
        pattern=DANGEROUS_CALLS["python-exec"],
        remediation="exec on untrusted input is remote code execution. Refactor to explicit code.",
    ),
    Rule(
        id="CODE/pickle-untrusted",
        description="pickle.load on potentially untrusted data",
        severity="high",
        pattern=DANGEROUS_CALLS["pickle-loads"],
        remediation="Unpickling executes arbitrary code. Prefer JSON or sign-and-verify the payload.",
    ),
    Rule(
        id="CODE/yaml-unsafe-load",
        description="yaml.load without a safe Loader",
        severity="high",
        pattern=DANGEROUS_CALLS["yaml-unsafe-load"],
        remediation="Use yaml.safe_load; yaml.load can instantiate arbitrary Python objects.",
    ),
    Rule(
        id="CODE/weak-hash",
        description="Weak hash (MD5/SHA-1) used",
        severity="medium",
        pattern=DANGEROUS_CALLS["md5-sha1"],
        remediation="Use SHA-256 or better; MD5/SHA-1 are collision-broken.",
    ),
    Rule(
        id="CODE/random-for-crypto",
        description="random module used where randomness feeds security decisions",
        severity="medium",
        pattern=DANGEROUS_CALLS["random-for-crypto"],
        remediation="Use the secrets module for tokens, keys, and nonces.",
    ),
    Rule(
        id="CODE/tls-verification-disabled",
        description="TLS certificate verification disabled",
        severity="high",
        pattern=INSECURE_TLS,
        remediation="Never ship verify=False/CERT_NONE. Fix the trust chain instead.",
    ),
    Rule(
        id="CODE/sql-fstring",
        description="SQL query built with an f-string",
        severity="high",
        pattern=SQL_FSTRING,
        remediation="Use parameterised queries (placeholders) instead of string interpolation.",
    ),
    Rule(
        id="CODE/shell-true",
        description="subprocess call with shell=True",
        severity="high",
        pattern=SHELL_TRUE,
        remediation="Pass an argument list instead of shell=True to avoid command injection.",
    ),
)

ALL_RULES: tuple[Rule, ...] = SECRET_RULES + CODE_RULES

# Built-in allowlist: these file basenames are almost certainly fixtures/examples.
DEFAULT_IGNORED_BASENAMES = {"test_", "_test", "conftest.py", "example", "fixture"}

# Text fragments that mean the match is a placeholder, not a real secret.
PLACEHOLDER_MARKERS = (
    "<your", "<api", "xxxx", "...", "your-key", "your_key", "changeme",
    "changeme", "placeholder", "dummy", "example.com", "sample",
)
