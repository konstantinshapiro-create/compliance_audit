import json
from datetime import datetime, timezone
from typing import Any
from core.models import EvidenceEnvelope
from audits.sdlc_change.rules import SegregationOfDutiesRule, DocumentationLinkRule
from adapters.storage.local_store import LocalEvidenceStore
from adapters.connectors.sdlc_tools import SDLCConnector
from adapters.llm.judge_agent import ComplianceJudgeAgent


def _make_envelope(normalized: dict) -> EvidenceEnvelope:
    return EvidenceEnvelope(
        subject_id="PR-100",
        audit_type="sdlc_change",
        collected_at=datetime.now(timezone.utc),
        sha256_hash="abc123def456",
        raw_payload={},
        normalized=normalized,
        source_urls=["https://dev.azure.com/org/proj/_git/repo/pullrequest/100"],
    )


def test_sod_rule_passes_with_independent_approver():
    rule = SegregationOfDutiesRule()
    env = _make_envelope({
        "author_id": "alice@company.com",
        "approver_ids": ["bob@company.com"],
        "build_succeeded": True,
    })
    finding = rule.evaluate(env)
    assert finding is not None
    assert finding.status == "PASS"


def test_sod_rule_fails_on_self_approval():
    rule = SegregationOfDutiesRule()
    env = _make_envelope({
        "author_id": "alice@company.com",
        "approver_ids": ["alice@company.com"],
        "build_succeeded": True,
    })
    finding = rule.evaluate(env)
    assert finding is not None
    assert finding.status == "FAIL"


def test_doc_rule_escalates_when_wiki_url_missing():
    rule = DocumentationLinkRule()
    env = _make_envelope({
        "jira_key": "PAY-881",
        "confluence_urls": [],
    })
    finding = rule.evaluate(env)
    assert finding is None


class MockSDLCLLMClient:
    def __init__(self):
        self.step = 0

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        self.step += 1
        if self.step == 1:
            return {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "search_confluence_candidates", "arguments": '{"keywords": ["payment", "webhook"]}'},
                }],
            }
        return {
            "role": "assistant",
            "content": json.dumps({
                "resolved_as_valid_match": True,
                "reference_url": "https://example.atlassian.net/wiki/spaces/ENG/pages/99281",
                "quoted_evidence": "Applies to src/payments/webhook_handler.py (Jira PAY-881).",
                "rationale": "RFC-019 explicitly references Jira PAY-881 and webhook_handler.py.",
            }),
            "tool_calls": None,
        }


def test_sdlc_judge_agent_flags_needs_review(tmp_path):
    store = LocalEvidenceStore(base_dir=str(tmp_path))
    connector = SDLCConnector(store=store)
    env = _make_envelope({"jira_key": "PAY-881", "confluence_urls": []})
    store.save_envelope(env)

    agent = ComplianceJudgeAgent(toolkit=connector.get_agent_toolkit(), llm_client=MockSDLCLLMClient())
    finding = agent.evaluate_escalation("CHG-02-DOC", env)
    assert finding.status == "NEEDS_REVIEW"
    assert finding.evaluated_by == "LLM_AGENT"
    assert "https://example.atlassian.net/wiki/spaces/ENG/pages/99281" in finding.citations
