"""The command line itself: config discovery, --version, show, and a server-free run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from tests.unit.test_ui_report_view import _report
from typer.testing import CliRunner

from evtx_triage import __version__
from evtx_triage import config as config_module
from evtx_triage.cli import app
from evtx_triage.config import Config, default_config_path

runner = CliRunner()


@pytest.fixture
def offline_config(repo_root: Path, tmp_path: Path) -> Path:
    """The shipped config, but counting tokens by estimate and with absolute knowledge paths.

    Test machines may not have the model's tokenizer file from the Foundry Local cache.
    """
    text = (repo_root / "config" / "default.toml").read_text(encoding="utf-8")
    text = text.replace('"../knowledge/', f'"{(repo_root / "knowledge").as_posix()}/')
    text = text.replace('token_counter = "tokenizer"', 'token_counter = "estimate"')
    path = tmp_path / "offline.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_default_config_is_found_outside_the_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(config_module.CONFIG_ENV, raising=False)
    found = default_config_path()
    assert found.is_file()
    assert found.resolve() == config_module.REPO_DEFAULT


def test_environment_variable_names_the_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    chosen = tmp_path / "mine.toml"
    monkeypatch.setenv(config_module.CONFIG_ENV, str(chosen))
    assert default_config_path() == chosen


def test_triage_without_any_model_server(offline_config: Path, mini_csv: Path, tmp_path: Path) -> None:
    """--no-llm --no-retrieval needs no Foundry Local server; pytest-socket would catch a connection."""
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "triage",
            str(mini_csv),
            "--config",
            str(offline_config),
            "--out",
            str(out),
            "--no-llm",
            "--no-retrieval",
            "--format",
            "json,md,html",
        ],
    )
    assert result.exit_code == 0, result.output
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["deterministic"]["provenance"]["retrieval"] == {"retriever": "none"}
    assert (out / "report.md").is_file()
    assert (out / "report.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_unknown_format_is_rejected(offline_config: Path, mini_csv: Path) -> None:
    result = runner.invoke(app, ["triage", str(mini_csv), "--config", str(offline_config), "--format", "pdf"])
    assert result.exit_code != 0


def test_unreadable_csv_is_an_error_message(offline_config: Path, tmp_path: Path) -> None:
    broken = tmp_path / "latin.csv"
    broken.write_bytes("Timestamp,RuleTitle\n\xfc\n".encode("latin-1"))
    result = runner.invoke(
        app,
        ["triage", str(broken), "--config", str(offline_config), "--no-llm", "--no-retrieval"],
    )
    assert result.exit_code == 2
    assert "not UTF-8" in result.output
    assert not isinstance(result.exception, UnicodeDecodeError)


@pytest.fixture
def report_dir(config: Config, mini_csv: Path, tmp_path: Path) -> Path:
    report: dict[str, Any] = _report(config, mini_csv)
    (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return tmp_path


def test_show_renders_an_existing_report(report_dir: Path) -> None:
    before = (report_dir / "report.json").read_bytes()
    result = runner.invoke(app, ["show", str(report_dir), "--format", "terminal,md,html"])
    assert result.exit_code == 0, result.output
    assert (report_dir / "report.md").is_file()
    assert (report_dir / "report.html").is_file()
    assert (report_dir / "report.json").read_bytes() == before, "show never rewrites the JSON"


def test_show_refuses_a_file_that_is_not_a_report(tmp_path: Path) -> None:
    other = tmp_path / "other.json"
    other.write_text('{"hello": 1}', encoding="utf-8")
    result = runner.invoke(app, ["show", str(other)])
    assert result.exit_code == 2
    assert "not an evtx-triage report" in result.output
