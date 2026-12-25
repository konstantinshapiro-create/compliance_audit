from pathlib import Path
from core.models import AuditReport


def render_markdown_report(report: AuditReport, output_path: str | None = None) -> str:
    """Stage 4B: Deterministic report generation from validated Pydantic AuditReport."""
    target = output_path or f"./audit_vault/compliance_report_{report.audit_type}.md"
    Path(target).parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# Compliance Audit Report: `{report.audit_type}` ({report.audit_id})",
        f"**Generated At:** {report.generated_at.isoformat()}  ",
        f"**Summary Metrics:** {report.pass_count} Passed | {report.fail_count} Failed | {report.needs_review_count} Needs Human Review\n",
        "## Executive Summary",
        f"{report.executive_summary}\n",
        "## Detailed Control Findings",
        "| Subject | Control | Status | Evaluated By | Rationale | Citations |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in report.findings:
        cites = "<br>".join(f.citations)
        lines.append(f"| {f.subject_id} | {f.control_id} | **{f.status}** | {f.evaluated_by} | {f.rationale} | {cites} |")

    content = "\n".join(lines)
    Path(target).write_text(content, encoding="utf-8")
    return content
