"""One function per model provider, all with the same shape: (model, system, turns) -> text.

Model names are never defaulted: providers retire models, and a stale default silently
turns every run into a fallback. LLM_MODEL must be set.

Temperature is only sent to OpenAI gpt-4* models: reasoning models and newer Claude models
reject it, and nothing downstream depends on deterministic sampling (policy validates every draft).
"""
import os

from dotenv import dotenv_values, load_dotenv

from .data import ROOT

# Environment variables each provider needs, in detection order.
CREDENTIALS = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "bedrock": ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"),
}
PROVIDERS = tuple(CREDENTIALS)
MAX_TOKENS = 1500
TIMEOUT_S = 30
REASONING_TIMEOUT_S = 120


class ProviderError(Exception):
    pass


def load_env() -> None:
    """Read .env from the project root. Variables already set in the shell win,
    and blank placeholders count as unset (an empty AWS_SESSION_TOKEN would confuse boto3)."""
    path = ROOT / ".env"
    load_dotenv(path, override=False)
    for name in dotenv_values(path):
        if not os.environ.get(name, "").strip():
            os.environ.pop(name, None)


def _has_credentials(provider: str) -> bool:
    return all(os.getenv(name, "").strip() for name in CREDENTIALS[provider])


def pick_provider() -> str | None:
    """LLM_PROVIDER picks the provider and only its own credentials are used.
    Without it, the first provider that has credentials is used."""
    explicit = os.getenv("LLM_PROVIDER", "").strip().lower()
    if explicit:
        if explicit not in PROVIDERS:
            raise ProviderError(f"LLM_PROVIDER must be one of {list(PROVIDERS)}, got '{explicit}'")
        if not _has_credentials(explicit):
            raise ProviderError(f"LLM_PROVIDER={explicit} but {' / '.join(CREDENTIALS[explicit])} is not set")
        return explicit
    return next((p for p in PROVIDERS if _has_credentials(p)), None)


def model_for(provider: str) -> str:
    model = os.getenv("LLM_MODEL", "").strip()
    if not model:
        raise ProviderError(f"LLM_MODEL is not set. Set it to a model your {provider} account can use.")
    return model


def complete(provider: str, system: str, turns: list[dict]) -> str:
    """turns alternate user/assistant, starting with user."""
    model = model_for(provider)
    return {"openai": _openai, "anthropic": _anthropic, "bedrock": _bedrock}[provider](model, system, turns)


def _openai(model, system, turns) -> str:
    from openai import OpenAI
    # Anything that isn't gpt-4* is treated as a reasoning model: no temperature, a reasoning
    # effort instead, and a longer timeout.
    reasoning = not model.startswith("gpt-4")
    extra = ({"reasoning_effort": os.getenv("LLM_REASONING_EFFORT", "medium")} if reasoning
             else {"temperature": 0})
    resp = OpenAI(timeout=REASONING_TIMEOUT_S if reasoning else TIMEOUT_S, max_retries=1).chat.completions.create(
        model=model, response_format={"type": "json_object"},
        messages=[{"role": "system", "content": system}, *turns], **extra,
    )
    return resp.choices[0].message.content or ""


def _anthropic(model, system, turns) -> str:
    from anthropic import Anthropic
    resp = Anthropic(timeout=TIMEOUT_S, max_retries=1).messages.create(
        model=model, system=system, messages=turns, max_tokens=MAX_TOKENS,
    )
    return "".join(block.text for block in resp.content if block.type == "text")


def _bedrock(model, system, turns) -> str:
    # boto3 reads AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN if set) itself.
    import boto3
    from botocore.config import Config

    region = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"
    client = boto3.client("bedrock-runtime", region_name=region,
                          config=Config(read_timeout=TIMEOUT_S, retries={"max_attempts": 2}))
    # Converse is Bedrock's model-agnostic API, so LLM_MODEL can be any chat model enabled in the account.
    resp = client.converse(
        modelId=model,
        system=[{"text": system}],
        messages=[{"role": t["role"], "content": [{"text": t["content"]}]} for t in turns],
        inferenceConfig={"maxTokens": MAX_TOKENS},
    )
    return "".join(part.get("text", "") for part in resp["output"]["message"]["content"])
