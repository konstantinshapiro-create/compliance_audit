import json
from typing import Any
from core.models import EvidenceEnvelope, ControlFinding, EscalationVerdict, AgentToolkit
from core.ports import LLMClient


class ComplianceJudgeAgent:
    """
    Generic, domain- and model-agnostic Stage 3B Escalation Reviewer & Stage 4A Narrator.
    Accepts any AgentToolkit (SDLC, IAM, Cloud, etc.) and any LLMClient implementation.
    """

    def __init__(self, toolkit: AgentToolkit, llm_client: LLMClient):
        self.toolkit = toolkit
        self.llm = llm_client

    def evaluate_escalation(self, control_id: str, envelope: EvidenceEnvelope) -> ControlFinding:
        """Stage 3B: Bounded tool-calling agent for ambiguous compliance escalations."""
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.toolkit.system_prompt},
            {
                "role": "user",
                "content": f"Evaluate control '{control_id}' for subject_id: {envelope.subject_id}",
            },
        ]

        for _ in range(4):
            assistant_msg = self.llm.chat(messages=messages, tools=self.toolkit.tool_schemas)
            clean_msg = {k: v for k, v in assistant_msg.items() if v is not None}
            messages.append(clean_msg)

            tool_calls = assistant_msg.get("tool_calls")
            if not tool_calls:
                break

            for tc in tool_calls:
                fn_name = tc["function"]["name"]
                fn_args = json.loads(tc["function"].get("arguments") or "{}")
                tool_fn = self.toolkit.tool_map.get(fn_name)
                result = tool_fn(**fn_args) if tool_fn else {"error": f"Unknown tool: {fn_name}"}
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "content": json.dumps(result, default=str),
                })

        raw_content = messages[-1].get("content") or "{}"
        start_idx = raw_content.find("{")
        end_idx = raw_content.rfind("}")
        json_str = raw_content[start_idx : end_idx + 1] if start_idx != -1 and end_idx != -1 else "{}"
        verdict = EscalationVerdict.model_validate_json(json_str)

        if verdict.resolved_as_valid_match:
            citations = list(envelope.source_urls)
            if verdict.reference_url and verdict.reference_url not in citations:
                citations.append(verdict.reference_url)
            if verdict.quoted_evidence:
                citations.append(f'Quote: "{verdict.quoted_evidence}"')
            return ControlFinding(
                control_id=control_id,
                subject_id=envelope.subject_id,
                status="NEEDS_REVIEW",  # Guardrail: Agentic resolutions always route to human sign-off
                evaluated_by="LLM_AGENT",
                rationale=f"Agentic review supported exception/match (pending human sign-off): {verdict.rationale}",
                citations=citations,
            )

        return ControlFinding(
            control_id=control_id,
            subject_id=envelope.subject_id,
            status="FAIL",
            evaluated_by="LLM_AGENT",
            rationale=f"Control escalation failed verification: {verdict.rationale}",
            citations=envelope.source_urls,
        )

    def draft_executive_summary(self, findings: list[ControlFinding]) -> str:
        """Stage 4A: Summarizes already-computed findings without altering counts."""
        findings_digest = [f.model_dump() for f in findings]
        assistant_msg = self.llm.chat(
            messages=[
                {
                    "role": "system",
                    "content": "Summarize these compliance audit findings in 3 concise sentences. Do not alter any statuses or counts.",
                },
                {"role": "user", "content": json.dumps(findings_digest)},
            ]
        )
        return (assistant_msg.get("content") or "").strip()
