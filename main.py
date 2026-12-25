import argparse
from datetime import datetime, timedelta, timezone
from adapters.storage.local_store import LocalEvidenceStore
from adapters.connectors.sdlc_tools import SDLCConnector
from adapters.connectors.iam_tools import AWSIAMJSMConnector
from adapters.llm.client import LLMConfig, LiteLLMClient
from adapters.llm.judge_agent import ComplianceJudgeAgent
from adapters.reporting.renderer import render_markdown_report
from audits.sdlc_change.rules import SegregationOfDutiesRule, DocumentationLinkRule
from audits.iam_access.rules import TerminatedUserRevocationRule, PrivilegedAccessAuthorizationRule
from core.engine import ComplianceAuditEngine


def build_engine(audit_type: str, store: LocalEvidenceStore, llm_client: LiteLLMClient) -> ComplianceAuditEngine:
    if audit_type == "sdlc_change":
        connector = SDLCConnector(store=store)
        rules = [SegregationOfDutiesRule(), DocumentationLinkRule()]
    elif audit_type == "iam_access":
        connector = AWSIAMJSMConnector(store=store)
        rules = [TerminatedUserRevocationRule(), PrivilegedAccessAuthorizationRule()]
    else:
        raise ValueError(f"Unsupported audit_type: {audit_type}")

    agent = ComplianceJudgeAgent(toolkit=connector.get_agent_toolkit(), llm_client=llm_client)
    return ComplianceAuditEngine(collector=connector, store=store, rules=rules, agent=agent)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run a compliance audit pipeline.")
    parser.add_argument(
        "--audit",
        choices=["sdlc_change", "iam_access"],
        default="sdlc_change",
        help="Select which compliance audit plugin to execute.",
    )
    parser.add_argument(
        "--vault-dir",
        default="./audit_vault",
        help="Directory path for immutable raw JSON artifacts and SQLite index.",
    )
    args = parser.parse_args()

    store = LocalEvidenceStore(base_dir=args.vault_dir)
    llm_client = LiteLLMClient(config=LLMConfig.from_env())
    engine = build_engine(audit_type=args.audit, store=store, llm_client=llm_client)

    now = datetime.now(timezone.utc)
    report = engine.run_audit(args.audit, window_start=now - timedelta(days=7), window_end=now)
    md_output = render_markdown_report(report)
    print(md_output)
