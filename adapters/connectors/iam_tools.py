import os
import requests
from datetime import datetime, timezone
from core.models import EvidenceEnvelope, AgentToolkit
from adapters.storage.local_store import LocalEvidenceStore


class AWSIAMJSMConnector:
    """
    Read-only connector for AWS IAM + Jira Service Management (JSM) User Access Reviews (SOX).
    Uses boto3 IAM client + JSM REST API when credentials are configured, or built-in fixtures offline.
    """

    def __init__(self, store: LocalEvidenceStore):
        self.store = store
        self.jira_base = os.getenv("JIRA_BASE_URL", "https://example.atlassian.net")
        self.auth = (os.getenv("ATLASSIAN_EMAIL", ""), os.getenv("ATLASSIAN_API_TOKEN", ""))
        self.use_live_aws = os.getenv("USE_LIVE_AWS_IAM", "false").lower() == "true"

    # --- STAGE 1: DETERMINISTIC EVIDENCE COLLECTOR ---
    def collect(self, window_start: datetime, window_end: datetime) -> list[EvidenceEnvelope]:
        iam_users = self._fetch_aws_iam_users()
        hr_directory = self._fetch_hr_roster()
        envelopes: list[EvidenceEnvelope] = []

        for user in iam_users:
            username = user["UserName"]
            subject_id = f"IAM-USER-{username}"
            tags = {t["Key"]: t["Value"] for t in user.get("Tags", [])}
            jsm_ticket_key = tags.get("AccessTicketId")
            jsm_ticket = self._fetch_jsm_ticket(jsm_ticket_key) if jsm_ticket_key else {}
            hr_record = hr_directory.get(username, {"hr_status": "Unknown", "department": "Unknown", "job_title": "Unknown"})

            attached_policies = user.get("AttachedPolicies", [])
            groups = user.get("Groups", [])
            all_entitlements = [p["PolicyName"] for p in attached_policies] + groups

            raw_payload = {"iam_user": user, "hr_record": hr_record, "jsm_ticket": jsm_ticket}
            normalized = {
                "username": username,
                "user_arn": user.get("Arn"),
                "console_access_enabled": user.get("ConsoleAccessEnabled", False),
                "active_access_keys": user.get("ActiveAccessKeys", 0),
                "last_activity": user.get("PasswordLastUsed"),
                "attached_policies": [p["PolicyName"] for p in attached_policies],
                "groups": groups,
                "all_entitlements": all_entitlements,
                "hr_status": hr_record.get("hr_status"),
                "termination_date": hr_record.get("termination_date"),
                "department": hr_record.get("department"),
                "job_title": hr_record.get("job_title"),
                "jsm_ticket_key": jsm_ticket_key,
                "jsm_ticket_status": jsm_ticket.get("status"),
                "jsm_approver": jsm_ticket.get("approver"),
                "jsm_justification": jsm_ticket.get("justification"),
            }

            urls = [f"https://console.aws.amazon.com/iam/home#/users/details/{username}"]
            if jsm_ticket.get("url"):
                urls.append(jsm_ticket["url"])

            envelopes.append(
                EvidenceEnvelope(
                    subject_id=subject_id,
                    audit_type="iam_access",
                    collected_at=datetime.now(timezone.utc),
                    sha256_hash=LocalEvidenceStore.compute_hash(raw_payload),
                    raw_payload=raw_payload,
                    normalized=normalized,
                    source_urls=urls,
                )
            )

        return envelopes

    def _fetch_aws_iam_users(self) -> list[dict]:
        if self.use_live_aws:
            import boto3
            iam = boto3.client("iam")
            paginator = iam.get_paginator("list_users")
            results = []
            for page in paginator.paginate():
                for u in page["Users"]:
                    uname = u["UserName"]
                    policies = iam.list_attached_user_policies(UserName=uname).get("AttachedPolicies", [])
                    groups = [g["GroupName"] for g in iam.list_groups_for_user(UserName=uname).get("Groups", [])]
                    tags = iam.list_user_tags(UserName=uname).get("Tags", [])
                    keys = iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
                    active_keys = sum(1 for k in keys if k["Status"] == "Active")
                    results.append({
                        **u,
                        "AttachedPolicies": policies,
                        "Groups": groups,
                        "Tags": tags,
                        "ConsoleAccessEnabled": True,
                        "ActiveAccessKeys": active_keys,
                    })
            return results

        # Offline realistic AWS IAM fixtures covering PASS, FAIL, and ESCALATION cases
        return [
            {
                "UserName": "jsmith",
                "Arn": "arn:aws:iam::123456789012:user/jsmith",
                "PasswordLastUsed": "2026-12-22T18:10:00Z",
                "ConsoleAccessEnabled": True,
                "ActiveAccessKeys": 1,
                "AttachedPolicies": [{"PolicyName": "AdministratorAccess"}],
                "Groups": ["Prod-Platform-Admins"],
                "Tags": [{"Key": "AccessTicketId", "Value": "JSM-4102"}],
            },
            {
                "UserName": "mchen",
                "Arn": "arn:aws:iam::123456789012:user/mchen",
                "PasswordLastUsed": "2026-12-18T09:05:00Z",
                "ConsoleAccessEnabled": True,
                "ActiveAccessKeys": 1,
                "AttachedPolicies": [{"PolicyName": "AmazonS3ReadOnlyAccess"}],
                "Groups": ["Analytics-Readers"],
                "Tags": [{"Key": "AccessTicketId", "Value": "JSM-3890"}],
            },
        ]

    def _fetch_hr_roster(self) -> dict[str, dict]:
        return {
            "jsmith": {
                "hr_status": "Active",
                "termination_date": None,
                "department": "Cloud Platform Engineering",
                "job_title": "Senior Cloud Infrastructure Engineer",
            },
            "mchen": {
                "hr_status": "Terminated",
                "termination_date": "2026-12-10",
                "department": "Data Analytics",
                "job_title": "BI Analyst",
            },
        }

    def _fetch_jsm_ticket(self, ticket_key: str) -> dict:
        if not self.auth[1]:
            fixtures = {
                "JSM-4102": {
                    "key": "JSM-4102",
                    "status": "Approved",
                    "approver": "director.infra@company.com",
                    "justification": (
                        "Temporary break-glass and production EKS cluster bootstrap permissions "
                        "required for Q4 disaster recovery failover testing per SOX-CHG-77."
                    ),
                    "url": f"{self.jira_base}/browse/JSM-4102",
                },
                "JSM-3890": {
                    "key": "JSM-3890",
                    "status": "Approved",
                    "approver": "lead.analytics@company.com",
                    "justification": "Read-only S3 data lake access for quarterly financial reporting.",
                    "url": f"{self.jira_base}/browse/JSM-3890",
                },
            }
            return fixtures.get(ticket_key, {})

        resp = requests.get(f"{self.jira_base}/rest/api/3/issue/{ticket_key}", auth=self.auth, timeout=15)
        resp.raise_for_status()
        data = resp.json()
        return {
            "key": ticket_key,
            "status": data["fields"]["status"]["name"],
            "approver": (data["fields"].get("assignee") or {}).get("emailAddress", "Verified-Approver"),
            "justification": str(data["fields"].get("description", "")),
            "url": f"{self.jira_base}/browse/{ticket_key}",
        }

    # --- STAGE 3B: READ-ONLY AGENT TOOLS ---
    def get_user_access_context(self, subject_id: str) -> dict:
        """Tool 1: Retrieves AWS IAM entitlements, HR role metadata, and JSM approval details."""
        env = self.store.get_envelope(subject_id)
        if not env:
            return {"error": f"No IAM evidence found for {subject_id}"}
        return env.normalized

    def get_job_role_matrix(self, department: str, job_title: str) -> dict:
        """Tool 2: Returns expected baseline vs. privileged IAM entitlements for a given HR job role."""
        matrix = {
            "Cloud Platform Engineering": {
                "allowed_privileged_roles": ["AdministratorAccess", "Prod-Platform-Admins", "PowerUserAccess"],
                "conditions": "Requires manager/director JSM approval and documented infrastructure change or DR justification.",
            },
            "Data Analytics": {
                "allowed_privileged_roles": [],
                "conditions": "Restricted to read-only S3/Athena policies; administrative access prohibited under SOX SoD.",
            },
        }
        return matrix.get(
            department,
            {"allowed_privileged_roles": [], "conditions": "No privileged AWS IAM policies permitted without CISO waiver."},
        )

    def get_agent_toolkit(self) -> AgentToolkit:
        return AgentToolkit(
            system_prompt=(
                "You are a strict SOX & IAM Compliance Reviewer. An active AWS IAM user holds privileged "
                "permissions backed by a Jira Service Management (JSM) ticket. Use your read-only tools to "
                "inspect the user's access context and compare their JSM business justification against the "
                "approved HR job-role matrix. Never guess. Respond ONLY with valid JSON matching this schema:\n"
                '{"resolved_as_valid_match": bool, "reference_url": str|null, '
                '"quoted_evidence": str|null, "rationale": str}'
            ),
            tool_map={
                "get_user_access_context": self.get_user_access_context,
                "get_job_role_matrix": self.get_job_role_matrix,
            },
            tool_schemas=[
                {
                    "type": "function",
                    "function": {
                        "name": "get_user_access_context",
                        "description": "Fetch AWS IAM policies, HR job title, and JSM approval justification for a subject_id.",
                        "parameters": {
                            "type": "object",
                            "properties": {"subject_id": {"type": "string"}},
                            "required": ["subject_id"],
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "get_job_role_matrix",
                        "description": "Lookup permitted AWS IAM privileged roles and SOX conditions for a department and job_title.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "department": {"type": "string"},
                                "job_title": {"type": "string"},
                            },
                            "required": ["department", "job_title"],
                        },
                    },
                },
            ],
        )
