from pathlib import Path
import yaml
from core.models import EvidenceEnvelope, ControlFinding


def _load_privileged_keywords() -> list[str]:
    manifest_path = Path(__file__).parent / "manifest.yaml"
    if manifest_path.exists():
        data = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
        return data.get("privileged_entitlement_keywords", ["AdministratorAccess", "Admin"])
    return ["AdministratorAccess", "Admin"]


class TerminatedUserRevocationRule:
    control_id = "IAM-01-TERM"

    def evaluate(self, envelope: EvidenceEnvelope) -> ControlFinding | None:
        data = envelope.normalized
        hr_status = data.get("hr_status")
        has_active_creds = bool(data.get("console_access_enabled")) or int(data.get("active_access_keys", 0)) > 0

        if hr_status == "Terminated" and has_active_creds:
            term_date = data.get("termination_date", "unknown date")
            return ControlFinding(
                control_id=self.control_id,
                subject_id=envelope.subject_id,
                status="FAIL",
                evaluated_by="DETERMINISTIC_RULE",
                rationale=(
                    f"SOX Violation: User '{data.get('username')}' was terminated on {term_date} "
                    "but still retains active AWS IAM console or access key credentials."
                ),
                citations=envelope.source_urls,
            )

        return ControlFinding(
            control_id=self.control_id,
            subject_id=envelope.subject_id,
            status="PASS",
            evaluated_by="DETERMINISTIC_RULE",
            rationale=f"HR employment status '{hr_status}' aligns with active AWS IAM credential state.",
            citations=envelope.source_urls,
        )


class PrivilegedAccessAuthorizationRule:
    control_id = "IAM-02-PRIV"

    def __init__(self, privileged_keywords: list[str] | None = None):
        self.privileged_keywords = privileged_keywords or _load_privileged_keywords()

    def evaluate(self, envelope: EvidenceEnvelope) -> ControlFinding | None:
        data = envelope.normalized
        ticket_key = data.get("jsm_ticket_key")
        ticket_status = data.get("jsm_ticket_status")
        entitlements = data.get("all_entitlements", [])

        if not ticket_key or ticket_status != "Approved":
            return ControlFinding(
                control_id=self.control_id,
                subject_id=envelope.subject_id,
                status="FAIL",
                evaluated_by="DETERMINISTIC_RULE",
                rationale=f"Missing or unapproved JSM access request ticket (found: {ticket_key}, status: {ticket_status}).",
                citations=envelope.source_urls,
            )

        is_privileged = any(
            kw.lower() in ent.lower()
            for ent in entitlements
            for kw in self.privileged_keywords
        )

        if not is_privileged:
            return ControlFinding(
                control_id=self.control_id,
                subject_id=envelope.subject_id,
                status="PASS",
                evaluated_by="DETERMINISTIC_RULE",
                rationale=f"Standard non-privileged entitlements verified under approved ticket {ticket_key}.",
                citations=envelope.source_urls,
            )

        # Escalate privileged AWS IAM entitlements to Stage 3B Agent to verify JSM business justification vs. job role
        return None
