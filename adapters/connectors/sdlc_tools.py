import os
import re
import requests
from datetime import datetime, timezone
from core.models import EvidenceEnvelope, AgentToolkit
from adapters.storage.local_store import LocalEvidenceStore


class SDLCConnector:
    """Read-only connector for Jira, Azure DevOps, and Confluence."""

    def __init__(self, store: LocalEvidenceStore):
        self.store = store
        self.jira_base = os.getenv("JIRA_BASE_URL", "https://example.atlassian.net")
        self.wiki_base = f"{self.jira_base}/wiki"
        self.auth = (os.getenv("ATLASSIAN_EMAIL", ""), os.getenv("ATLASSIAN_API_TOKEN", ""))

    # --- STAGE 1: DETERMINISTIC EVIDENCE COLLECTOR ---
    def collect(self, window_start: datetime, window_end: datetime) -> list[EvidenceEnvelope]:
        raw_prs = self._fetch_merged_prs(window_start, window_end)
        envelopes: list[EvidenceEnvelope] = []

        for pr in raw_prs:
            pr_id = f"PR-{pr['pullRequestId']}"
            text_blob = f"{pr.get('title', '')} {pr.get('description', '')}"

            jira_match = re.search(r"\b([A-Z]{2,10}-\d+)\b", text_blob)
            jira_key = jira_match.group(1) if jira_match else None
            jira_data = self._fetch_jira_issue(jira_key) if jira_key else {}

            combined_text = f"{text_blob} {jira_data.get('description', '')}"
            wiki_urls = re.findall(r"https?://[^\s]+/wiki/spaces/[^\s\)]+", combined_text)

            raw_payload = {"pr": pr, "jira": jira_data}
            normalized = {
                "pr_id": pr_id,
                "pr_title": pr.get("title"),
                "pr_description": pr.get("description"),
                "author_id": pr.get("createdBy", {}).get("uniqueName"),
                "approver_ids": [
                    r["uniqueName"] for r in pr.get("reviewers", []) if r.get("vote", 0) >= 10
                ],
                "merged_at": pr.get("closedDate"),
                "build_succeeded": pr.get("build_succeeded", False),
                "jira_key": jira_key,
                "jira_status": jira_data.get("status"),
                "jira_summary": jira_data.get("summary"),
                "jira_description": jira_data.get("description"),
                "confluence_urls": list(set(wiki_urls)),
                "changed_files": pr.get("changed_files", []),
            }

            urls = [pr.get("url", "")] + ([jira_data["url"]] if jira_data.get("url") else []) + wiki_urls
            envelope = EvidenceEnvelope(
                subject_id=pr_id,
                audit_type="sdlc_change",
                collected_at=datetime.now(timezone.utc),
                sha256_hash=LocalEvidenceStore.compute_hash(raw_payload),
                raw_payload=raw_payload,
                normalized=normalized,
                source_urls=[u for u in urls if u],
            )
            envelopes.append(envelope)

        return envelopes

    def _fetch_merged_prs(self, start: datetime, end: datetime) -> list[dict]:
        return [
            {
                "pullRequestId": 1042,
                "title": "PAY-881: Add retry backoff to payment webhook processor",
                "description": "Implements exponential backoff for 502 gateway timeouts.",
                "createdBy": {"uniqueName": "alice@company.com"},
                "reviewers": [{"uniqueName": "bob@company.com", "vote": 10}],
                "closedDate": "2026-12-20T14:30:00Z",
                "build_succeeded": True,
                "changed_files": ["src/payments/webhook_handler.py", "tests/test_webhook.py"],
                "url": "https://dev.azure.com/org/project/_git/payments/pullrequest/1042",
            }
        ]

    def _fetch_jira_issue(self, issue_key: str) -> dict:
        if not self.auth[1]:
            return {
                "key": issue_key,
                "status": "Approved",
                "summary": "Payment webhook gateway timeout resilience",
                "description": "Handle upstream 502 responses gracefully during peak settlement.",
                "url": f"{self.jira_base}/browse/{issue_key}",
            }
        resp = requests.get(f"{self.jira_base}/rest/api/3/issue/{issue_key}", auth=self.auth, timeout=15)
        resp.raise_for_status()
        data = resp.json()
        return {
            "key": issue_key,
            "status": data["fields"]["status"]["name"],
            "summary": data["fields"]["summary"],
            "description": str(data["fields"].get("description", "")),
            "url": f"{self.jira_base}/browse/{issue_key}",
        }

    # --- STAGE 3B: READ-ONLY AGENT TOOLS ---
    def get_change_context(self, subject_id: str) -> dict:
        """Tool 1: Retrieves normalized ticket, PR, and file change context from Evidence Store."""
        env = self.store.get_envelope(subject_id)
        if not env:
            return {"error": f"No evidence found for {subject_id}"}
        return env.normalized

    def search_confluence_candidates(self, keywords: list[str], space_key: str = "ENG") -> list[dict]:
        """Tool 2: Searches Confluence via CQL for candidate specs/RFCs matching keywords."""
        if not self.auth[1]:
            return [
                {
                    "page_id": "99281",
                    "title": "RFC-019: Payment Webhook Resilience & Retry Architecture",
                    "url": f"{self.wiki_base}/spaces/{space_key}/pages/99281",
                    "excerpt": "Defines exponential backoff strategy for upstream 502 payment gateway errors...",
                }
            ]
        kw_clause = " OR ".join([f'text ~ "{kw}"' for kw in keywords[:5]])
        cql = f'space = "{space_key}" AND type = page AND ({kw_clause})'
        resp = requests.get(
            f"{self.wiki_base}/rest/api/content/search",
            params={"cql": cql, "limit": 5},
            auth=self.auth,
            timeout=15,
        )
        resp.raise_for_status()
        return [
            {
                "page_id": item["id"],
                "title": item["title"],
                "url": f"{self.wiki_base}{item['_links']['webui']}",
                "excerpt": item.get("excerpt", ""),
            }
            for item in resp.json().get("results", [])
        ]

    def read_confluence_page(self, page_id: str) -> dict:
        """Tool 3: Fetches plain-text content of a specific Confluence page for verification."""
        if not self.auth[1]:
            return {
                "page_id": page_id,
                "title": "RFC-019: Payment Webhook Resilience & Retry Architecture",
                "url": f"{self.wiki_base}/spaces/ENG/pages/{page_id}",
                "body": (
                    "Scope: Applies to src/payments/webhook_handler.py (Jira PAY-881).\n"
                    "Design: All upstream 502 errors must use exponential backoff up to 3 retries."
                ),
            }
        resp = requests.get(
            f"{self.wiki_base}/rest/api/content/{page_id}",
            params={"expand": "body.storage,version"},
            auth=self.auth,
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        clean_text = re.sub(r"<[^>]+>", " ", data["body"]["storage"]["value"])
        return {
            "page_id": page_id,
            "title": data["title"],
            "url": f"{self.wiki_base}{data['_links']['webui']}",
            "body": clean_text[:4000],
        }

    def get_agent_toolkit(self) -> AgentToolkit:
        return AgentToolkit(
            system_prompt=(
                "You are a strict IT Compliance Semantic Linker. A Pull Request and Jira ticket lack an "
                "explicit Confluence URL. Use your read-only tools to inspect the change context, search "
                "Confluence candidates, and read promising pages. Never guess. When finished, respond ONLY "
                "with valid JSON matching this schema:\n"
                '{"resolved_as_valid_match": bool, "reference_url": str|null, '
                '"quoted_evidence": str|null, "rationale": str}'
            ),
            tool_map={
                "get_change_context": self.get_change_context,
                "search_confluence_candidates": self.search_confluence_candidates,
                "read_confluence_page": self.read_confluence_page,
            },
            tool_schemas=[
                {
                    "type": "function",
                    "function": {
                        "name": "get_change_context",
                        "description": "Fetch normalized Jira ticket, PR details, and changed files for a subject_id.",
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
                        "name": "search_confluence_candidates",
                        "description": "Search Confluence pages using domain keywords to find missing design/RFC docs.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "keywords": {"type": "array", "items": {"type": "string"}},
                                "space_key": {"type": "string"},
                            },
                            "required": ["keywords"],
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "read_confluence_page",
                        "description": "Read the full plain-text content of a candidate Confluence page by page_id.",
                        "parameters": {
                            "type": "object",
                            "properties": {"page_id": {"type": "string"}},
                            "required": ["page_id"],
                        },
                    },
                },
            ],
        )
