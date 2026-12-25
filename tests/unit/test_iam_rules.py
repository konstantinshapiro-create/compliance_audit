import json
from datetime import datetime, timezone
from typing import Any
from core.models import EvidenceEnvelope
from audits.iam_access.rules import TerminatedUserRevocationRule, PrivilegedAccessAuthorizationRule
from adapters.storage.local_store import LocalEvidenceStore
from adapters.connectors.iam_tools import AWSIAMJSMConnector
from adapters.llm.judge_agent import ComplianceJudgeAgent


def _make_iam_envelope(normalized: dict) -> EvidenceEnvelope:
    return EvidenceEnvelope(
        subject_id="IAM-USER-jsmith",
        audit_type="iam_access",
        collected_at=datetime.now(timezone.utc),
        sha256_hash="iam987654321",
        raw_payload={},
        normalized=normalized,
        source_urls=["https://console.aws.amazon.com/iam/home#/users/details/jsmith"],
    )


def test_terminated_user_with_active_credentials_fails():
    rule = TerminatedUserRevocationRule()
    env = _make_iam_envelope({
        "username": "mchen",
        "hr_status": "Terminated",
        "termination_date": "2026-12-10",
        "console_access_enabled": True,
        "active_access_keys": 1,
    })
    finding = rule.evaluate(env)
    assert finding is not None
    assert finding.status == "FAIL"
    assert finding.evaluated_by == "DETERMINISTIC_RULE"


def test_standard_approved_role_passes_deterministically():
    rule = PrivilegedAccessAuthorizationRule(privileged_keywords=["AdministratorAccess"])
    env = _make_iam_envelope({
        "jsm_ticket_key": "JSM-3890",
        "jsm_ticket_status": "Approved",
        "all_entitlements": ["AmazonS3ReadOnlyAccess"],
    })
    finding = rule.evaluate(env)
    assert finding is not None
    assert finding.status == "PASS"


def test_privileged_role_escalates_to_stage_3b_agent():
    rule = PrivilegedAccessAuthorizationRule(privileged_keywords=["AdministratorAccess"])
    env = _make_iam_envelope({
        "jsm_ticket_key": "JSM-4102",
        "jsm_ticket_status": "Approved",
        "all_entitlements": ["AdministratorAccess"],
    })
    finding = rule.evaluate(env)
    assert finding is None


class MockIAMLLMClient:
    def __init__(self):
        self.step = 0

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        self.step += 1
        if self.step == 1:
            return {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call_iam_1",
                    "type": "function",
                    "function": {
                        "name": "get_job_role_matrix",
                        "arguments": '{"department": "Cloud Platform Engineering", "job_title": "Senior Cloud Infrastructure Engineer"}',
                    },
                }],
            }
        return {
            "role": "assistant",
            "content": json.dumps({
                "resolved_as_valid_match": True,
                "reference_url": "https://example.atlassian.net/browse/JSM-4102",
                "quoted_evidence": "Temporary break-glass and production EKS cluster bootstrap permissions required for Q4 DR testing.",
                "rationale": "AdministratorAccess aligns with Senior Cloud Infrastructure Engineer role matrix and approved JSM-4102 DR scope.",
            }),
            "tool_calls": None,
        }


def test_iam_judge_agent_evaluates_privileged_access(tmp_path):
    store = LocalEvidenceStore(base_dir=str(tmp_path))
    connector = AWSIAMJSMConnector(store=store)
    env = _make_iam_envelope({
        "jsm_ticket_key": "JSM-4102",
        "jsm_ticket_status": "Approved",
        "all_entitlements": ["AdministratorAccess"],
    })
    store.save_envelope(env)

    agent = ComplianceJudgeAgent(toolkit=connector.get_agent_toolkit(), llm_client=MockIAMLLMClient())
    finding = agent.evaluate_escalation("IAM-02-PRIV", env)
    assert finding.status == "NEEDS_REVIEW"
    assert finding.evaluated_by == "LLM_AGENT"
    assert "https://example.atlassian.net/browse/JSM-4102" in finding.citations
