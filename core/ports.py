from datetime import datetime
from typing import Any, Protocol
from core.models import EvidenceEnvelope, ControlFinding, AgentToolkit


class EvidenceCollector(Protocol):
    def collect(self, window_start: datetime, window_end: datetime) -> list[EvidenceEnvelope]: ...
    def get_agent_toolkit(self) -> AgentToolkit: ...


class EvidenceStore(Protocol):
    def save_envelope(self, envelope: EvidenceEnvelope) -> None: ...
    def get_envelope(self, subject_id: str) -> EvidenceEnvelope | None: ...
    def list_envelopes(self, audit_type: str) -> list[EvidenceEnvelope]: ...
    def save_finding(self, finding: ControlFinding) -> None: ...


class DeterministicRule(Protocol):
    control_id: str

    def evaluate(self, envelope: EvidenceEnvelope) -> ControlFinding | None:
        """Return PASS/FAIL, or None to escalate to Stage 3B Agent."""
        ...


class LLMClient(Protocol):
    """Provider-agnostic LLM interface decoupling agent logic from any vendor SDK."""
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        ...


class SemanticAgent(Protocol):
    def evaluate_escalation(self, control_id: str, envelope: EvidenceEnvelope) -> ControlFinding: ...
    def draft_executive_summary(self, findings: list[ControlFinding]) -> str: ...
