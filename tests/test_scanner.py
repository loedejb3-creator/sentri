from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path

import pytest

from sentri.cli import main
from sentri.scanner import scan


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    """A tiny fake repo with one dangerous file and one clean file."""
    (tmp_path / "app.py").write_text(
        textwrap.dedent(
            """
            import os
            import requests

            API_KEY = "AKIAIOSFODNN7EXAMPLE"
            requests.post(url, verify=False)
            user = eval(os.environ["expr"])
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "clean.py").write_text("print('hello')\n", encoding="utf-8")
    return tmp_path


def test_scan_finds_aws_key(repo: Path):
    result = scan(str(repo))
    ids = {f.rule_id for f in result.findings}
    assert "SECRET/aws-access-key-id" in ids


def test_scan_finds_tls_disable_and_eval(repo: Path):
    result = scan(str(repo))
    ids = {f.rule_id for f in result.findings}
    assert "CODE/tls-verification-disabled" in ids
    assert "CODE/eval-call" in ids


def test_clean_file_yields_no_findings(tmp_path: Path):
    (tmp_path / "clean.py").write_text("print('hello')\n", encoding="utf-8")
    result = scan(str(tmp_path))
    assert result.findings == []
    assert result.files_scanned == 1


def test_skips_node_modules_and_git(tmp_path: Path):
    secret_file = tmp_path / "leak.py"
    secret_file.write_text('API_KEY = "x" * 30\n', encoding="utf-8")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "leak.py").write_text(
        'API_KEY = "x" * 30\n', encoding="utf-8"
    )
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "leak.py").write_text('API_KEY = "x" * 30\n', encoding="utf-8")

    result = scan(str(tmp_path))
    paths = {f.path for f in result.findings}
    assert all(not p.startswith(("node_modules/", ".git/")) for p in paths)


def test_placeholders_are_ignored(tmp_path: Path):
    (tmp_path / "config.py").write_text(
        'API_KEY = "<your-api-key-here>"\nPASSWORD = "changeme-placeholder"\n',
        encoding="utf-8",
    )
    result = scan(str(tmp_path))
    assert result.findings == []


def test_findings_redact_secrets(repo: Path):
    result = scan(str(repo))
    for f in result.findings:
        assert "AKIAIOSFODNN7EXAMPLEKEY123" not in f.snippet


def test_cli_exit_codes_and_json(repo: Path, capsys):
    assert main([str(repo)]) == 1
    capsys.readouterr()  # discard text output from the first run
    assert main([str(repo), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["files_scanned"] == 2
    assert payload["counts"]["high"] >= 3

    clean = repo.parent / "clean_repo"
    clean.mkdir()
    (clean / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert main([str(clean)]) == 0


def test_cli_bad_path_exits_two(tmp_path: Path):
    assert main([str(tmp_path / "missing")]) == 2
