from core.models import EvidenceEnvelope, ControlFinding


class SegregationOfDutiesRule:
    control_id = "CHG-01-SOD"

    def evaluate(self, envelope: EvidenceEnvelope) -> ControlFinding | None:
        data = envelope.normalized
        author = data.get("author_id")
        approvers = [a for a in data.get("approver_ids", []) if a != author]

        if not approvers:
            return ControlFinding(
                control_id=self.control_id,
                subject_id=envelope.subject_id,
                status="FAIL",
                evaluated_by="DETERMINISTIC_RULE",
                rationale=f"No independent approver found. Author '{author}' cannot self-approve.",
                citations=envelope.source_urls,
            )
        if not data.get("build_succeeded"):
            return ControlFinding(
                control_id=self.control_id,
                subject_id=envelope.subject_id,
                status="FAIL",
                evaluated_by="DETERMINISTIC_RULE",
                rationale="CI/CD build validation did not succeed prior to merge.",
                citations=envelope.source_urls,
            )
        return ControlFinding(
            control_id=self.control_id,
            subject_id=envelope.subject_id,
            status="PASS",
            evaluated_by="DETERMINISTIC_RULE",
            rationale=f"Independent approval verified ({', '.join(approvers)}) and CI build passed.",
            citations=envelope.source_urls,
        )


class DocumentationLinkRule:
    control_id = "CHG-02-DOC"

    def evaluate(self, envelope: EvidenceEnvelope) -> ControlFinding | None:
        data = envelope.normalized
        if not data.get("jira_key"):
            return ControlFinding(
                control_id=self.control_id,
                subject_id=envelope.subject_id,
                status="FAIL",
                evaluated_by="DETERMINISTIC_RULE",
                rationale="Pull Request has no linked Jira issue key.",
                citations=envelope.source_urls,
            )

        wiki_urls = data.get("confluence_urls", [])
        if wiki_urls:
            return ControlFinding(
                control_id=self.control_id,
                subject_id=envelope.subject_id,
                status="PASS",
                evaluated_by="DETERMINISTIC_RULE",
                rationale="Explicit Confluence documentation URL verified on ticket/PR.",
                citations=envelope.source_urls + wiki_urls,
            )

        return None
