from datetime import datetime
from typing import Any, Callable, Literal
from pydantic import BaseModel, Field


class EvidenceEnvelope(BaseModel):
    subject_id: str                 # e.g., "PR-1042" or "IAM-USER-jsmith"
    audit_type: str                 # e.g., "sdlc_change" or "iam_access"
    collected_at: datetime
    sha256_hash: str                # Tamper-evident hash of raw_payload
    raw_payload: dict[str, Any]     # Exact unmodified API JSON
    normalized: dict[str, Any]      # Correlated fields across connectors
    source_urls: list[str]


class ControlFinding(BaseModel):
    control_id: str                 # e.g., "CHG-01-SOD", "IAM-01-TERM"
    subject_id: str
    status: Literal["PASS", "FAIL", "NEEDS_REVIEW", "EXCEPTION_VALID"]
    evaluated_by: Literal["DETERMINISTIC_RULE", "LLM_AGENT"]
    rationale: str
    citations: list[str]            # Exact URLs, ticket IDs, ARNs, or quoted evidence


class EscalationVerdict(BaseModel):
    """Generic structured JSON contract returned by the Stage 3B Agent across any audit."""
    resolved_as_valid_match: bool
    reference_url: str | None = None
    quoted_evidence: str | None = None
    rationale: str


class AgentToolkit(BaseModel):
    """Domain-specific read-only tools and system instructions supplied by each connector."""
    model_config = {"arbitrary_types_allowed": True}
    system_prompt: str
    tool_map: dict[str, Callable[..., Any]]
    tool_schemas: list[dict[str, Any]] = Field(default_factory=list)


class AuditReport(BaseModel):
    audit_id: str
    audit_type: str
    generated_at: datetime
    total_subjects: int
    pass_count: int
    fail_count: int
    needs_review_count: int
    executive_summary: str
    findings: list[ControlFinding]
