"""Tests use the free mock model as the judge, and keep their logs out of ./logs."""

import pytest


@pytest.fixture(autouse=True)
def isolated_inspect(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_JUDGE_MODEL", "mockllm/judge")
    monkeypatch.setenv("INSPECT_LOG_DIR", str(tmp_path))
