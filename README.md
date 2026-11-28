# sentri

Fast, zero-config security linter for source code repositories. One command, no
config files, no dependencies. It finds the classes of mistakes that actually
leak: hardcoded credentials and dangerous calls (`eval`, `shell=True`,
`yaml.load`, disabled TLS verification, SQL string interpolation, weak hashing,
`random` used for security decisions).

## Install

```bash
pip install sentri
```

or from source:

```bash
git clone https://github.com/loedejb3-creator/sentri.git
cd sentri && pip install -e .[dev] && pytest
```

## Usage

```bash
# scan current directory (exit code 1 if findings >= medium severity)
sentri

# machine-readable output
sentri --format json

# only fail on high-severity findings
sentri --min-severity high

# scan another path quietly
sentri ~/projects/api --quiet
```

Example output:

```
sentri: scanned 42 file(s) in api/
sentri: 2 high, 1 medium, 0 low finding(s)
[HIGH  ] src/auth.py:12:12 SECRET/aws-access-key-id - AWS access key id literal
         match: AKIA...MPLE
         fix:   Revoke the key in IAM and load credentials from the environment or a secret manager.
[HIGH  ] src/api.py:31:18 CODE/sql-fstring - SQL query built with an f-string
         match: db.execute(f"SELECT ...
         fix:   Use parameterised queries (placeholders) instead of string interpolation.
```

## What it detects

| Class | Severity |
| --- | --- |
| AWS keys, GitHub/Slack tokens, embedded private keys, generic API keys, passwords, JWTs | high / medium |
| `eval` / `exec` / `pickle.load` / unsafe `yaml.load` | high |
| TLS verification disabled (`verify=False`, `CERT_NONE`) | high |
| SQL built with f-strings; `subprocess(..., shell=True)` | high |
| MD5/SHA-1; `random` used for tokens | medium |

## Design decisions

- **Secrets are redacted** in all output: matches are truncated so reports never
  become the leak.
- **Placeholder-aware**: `<your-api-key>`, `changeme`, `xxxx`, fixtures and
  example files are skipped, so it runs clean on real repos out of the box.
- **Ignore noise by default**: `node_modules`, `.git`, lockfiles, minified
  bundles, and binary files are skipped; huge files are capped at 1 MB.
- **CI-friendly**: `--format json`, `--min-severity`, and meaningful exit codes
  (0 clean, 1 findings, 2 usage error).

## Status

v0.1.0 — Python 3.10+. Tests run on 3.10–3.13 in CI, and the tool dogfoods
itself on its own repository in the same workflow.

## License

MIT
