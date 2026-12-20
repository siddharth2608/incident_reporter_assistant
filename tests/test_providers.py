import json

import pytest

from triage import llm, providers, signals
from triage.cli import load_report
from triage.data import load
from tests.test_safety import CASES, rules_only  # noqa: F401  (autouse fixture clears credentials)


def test_provider_detected_from_credentials(monkeypatch):
    assert providers.pick_provider() is None

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA...")
    assert providers.pick_provider() is None  # a key id alone is not usable
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    assert providers.pick_provider() == "bedrock"

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant")
    assert providers.pick_provider() == "anthropic"

    monkeypatch.setenv("OPENAI_API_KEY", "sk-oai")
    assert providers.pick_provider() == "openai"

    monkeypatch.setenv("LLM_PROVIDER", "bedrock")  # explicit choice beats detection order
    assert providers.pick_provider() == "bedrock"


def test_explicit_provider_uses_only_its_own_credentials(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-oai")
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    with pytest.raises(providers.ProviderError, match="ANTHROPIC_API_KEY is not set"):
        providers.pick_provider()  # does not quietly use the OpenAI key instead


def test_env_file_selects_provider_and_blanks_are_unset(monkeypatch, tmp_path):
    (tmp_path / ".env").write_text(
        "LLM_PROVIDER=anthropic\nLLM_MODEL=my-model\nANTHROPIC_API_KEY=sk-ant\n"
        "OPENAI_API_KEY=\nAWS_SESSION_TOKEN=\nLLM_REASONING_EFFORT=high\n"
    )
    monkeypatch.setattr(providers, "ROOT", tmp_path)
    monkeypatch.setattr(providers.os, "environ", providers.os.environ.copy())  # keep the test hermetic
    providers.os.environ["LLM_REASONING_EFFORT"] = "low"  # shell value must beat .env

    providers.load_env()

    assert providers.pick_provider() == "anthropic"
    assert providers.model_for("anthropic") == "my-model"
    assert "OPENAI_API_KEY" not in providers.os.environ and "AWS_SESSION_TOKEN" not in providers.os.environ
    assert providers.os.environ["LLM_REASONING_EFFORT"] == "low"


def test_unknown_provider_is_rejected(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    with pytest.raises(providers.ProviderError):
        providers.pick_provider()


def test_model_must_be_set_explicitly(monkeypatch):
    with pytest.raises(providers.ProviderError, match="LLM_MODEL is not set"):
        providers.model_for("openai")
    monkeypatch.setenv("LLM_MODEL", "my-model")
    assert providers.model_for("bedrock") == "my-model"


def test_missing_model_falls_back_with_clear_reason(monkeypatch):
    kb = load()
    report = load_report(CASES / "07_data_loss.json")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    d, by, error = llm.draft(report, signals.compute(report, kb), [], kb)
    assert by == "fallback" and "LLM_MODEL is not set" in error


def test_json_wrapped_in_prose_is_parsed():
    assert json.loads(llm.extract_json('Sure!\n```json\n{"a": 1}\n```')) == {"a": 1}


def test_provider_failure_or_bad_config_falls_back(monkeypatch):
    kb = load()
    report = load_report(CASES / "07_data_loss.json")
    args = (report, signals.compute(report, kb), [], kb)

    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    d, by, error = llm.draft(*args)  # unknown provider
    assert by == "fallback" and "ProviderError" in error

    def boom(*_):
        raise TimeoutError("upstream timeout")

    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant")
    monkeypatch.setenv("LLM_MODEL", "any-model")
    monkeypatch.setattr(providers, "complete", boom)
    d, by, error = llm.draft(*args)
    assert by == "fallback" and "TimeoutError" in error
    assert d.severity == "SEV1"
