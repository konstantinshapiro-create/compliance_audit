import uuid
from datetime import datetime, timezone
from core.models import AuditReport, ControlFinding
from core.ports import EvidenceCollector, EvidenceStore, DeterministicRule, SemanticAgent


class ComplianceAuditEngine:
    def __init__(
        self,
        collector: EvidenceCollector,
        store: EvidenceStore,
        rules: list[DeterministicRule],
        agent: SemanticAgent,
    ):
        self.collector = collector
        self.store = store
        self.rules = rules
        self.agent = agent

    def run_audit(self, audit_type: str, window_start: datetime, window_end: datetime) -> AuditReport:
        # Stage 1 & 2: Collect raw evidence, hash, and persist immutably
        envelopes = self.collector.collect(window_start, window_end)
        for env in envelopes:
            self.store.save_envelope(env)

        # Stage 3A & 3B: Evaluate deterministic rules first; escalate None to Agent
        all_findings: list[ControlFinding] = []
        for env in self.store.list_envelopes(audit_type):
            for rule in self.rules:
                finding = rule.evaluate(env)
                if finding is None:
                    finding = self.agent.evaluate_escalation(rule.control_id, env)
                self.store.save_finding(finding)
                all_findings.append(finding)

        # Stage 4A: Bounded narrative summary + exact deterministic counts
        summary = self.agent.draft_executive_summary(all_findings)
        return AuditReport(
            audit_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            audit_type=audit_type,
            generated_at=datetime.now(timezone.utc),
            total_subjects=len(envelopes),
            pass_count=sum(1 for f in all_findings if f.status in ("PASS", "EXCEPTION_VALID")),
            fail_count=sum(1 for f in all_findings if f.status == "FAIL"),
            needs_review_count=sum(1 for f in all_findings if f.status == "NEEDS_REVIEW"),
            executive_summary=summary,
            findings=all_findings,
        )
