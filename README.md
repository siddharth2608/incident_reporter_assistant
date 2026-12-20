## First-time setup

You need Python 3.10 or newer and an API key for OpenAI, Anthropic, or AWS Bedrock.

```bash
# 1. create a virtual environment and install the dependencies
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2. create your settings file
cp .env.example .env
```

Open `.env` and fill in three things:

```
LLM_PROVIDER=openai                 # openai, anthropic or bedrock
LLM_MODEL=<a model your account can use>
OPENAI_API_KEY=sk-...               # or ANTHROPIC_API_KEY, or the AWS keys for Bedrock
```

There is no default model on purpose, because providers retire model names. To see what your OpenAI key can use:

For Bedrock, set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_REGION` instead of an API key.

## Run it

```bash
.venv/bin/python -m triage run evals/cases/02_regression_after_deploy.json
```

Other cases to try:

```bash
.venv/bin/python -m triage run evals/cases/09_security_disguised_as_minor.json   # "minor" report that is really a security issue
.venv/bin/python -m triage run evals/cases/05_insufficient_info.json             # too little information
```

To triage your own report, save it as JSON and pass the path:

```json
{
  "id": "R-20",
  "title": "Login page returns 500",
  "description": "Users cannot sign in since 14:35",
  "service": "auth",
  "source": "customer",
  "reported_at": "2026-12-15T14:40:00Z"
}
```

`source` is `alert`, `customer` or `internal`. The mock health and deploy data only covers December 2026, so use dates around then.


## If it says `drafted by fallback`

The model was not used and a simple rule-based drafter ran instead. The line right under it says why. The usual causes:

## Where output goes

Each run writes a step-by-step trace to `out/traces/`, and the mock tool calls go to `out/actions.jsonl`. Eval results are in `out/evals/report.json`. The `out/` folder is created automatically.