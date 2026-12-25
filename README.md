# Agentic Compliance Audit Platform (Multi-Audit & Model-Agnostic)

A domain-agnostic, Hexagonal Architecture implementation of a **Rules-First, Agentic-Second** compliance audit pipeline supporting multiple audit plugins (`sdlc_change` and `iam_access`) and a **provider-agnostic LLM adapter**.

## Supported Audits (CLI Selector)
Run either audit plugin from the command line:
```bash
python main.py --audit sdlc_change
python main.py --audit iam_access
```

## Switching LLM Providers (Zero Code Changes)
Configure `.env` (see `.env.example`) to point to any local or cloud model via `LLMConfig`:
- **Local Ollama:** `LLM_MODEL=ollama/llama3:latest` and `LLM_API_BASE=http://localhost:11434`
- **AWS Bedrock (IAM Role / boto3):** `LLM_MODEL=bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0` (leave `LLM_API_KEY` blank)
- **OpenAI / Azure OpenAI:** `LLM_MODEL=gpt-4o-mini` or `azure/<deployment_name>`

## Structure
- `core/`: Pure Python domain models (`models.py`), `Protocol` ports (`ports.py`), and orchestration engine (`engine.py`).
- `adapters/llm/`: Model-agnostic `LLMConfig`, `LiteLLMClient` (`client.py`), and generic `ComplianceJudgeAgent` (`judge_agent.py`).
- `adapters/storage/`: Two-tier immutable evidence store (`local_store.py`).
- `adapters/connectors/`: Read-only connectors & Stage 3B agent toolkits for SDLC (`sdlc_tools.py`) and AWS IAM + Jira Service Management (`iam_tools.py`).
- `adapters/reporting/`: Deterministic Markdown report renderer (`renderer.py`).
- `audits/sdlc_change/`: SDLC Change Management deterministic rules (`rules.py`).
- `audits/iam_access/`: User Access Reviews (AWS IAM / SOX) manifest (`manifest.yaml`) and rules (`rules.py`).
- `tests/unit/`: Offline unit tests for both SDLC and IAM rules + generic agent loop.
