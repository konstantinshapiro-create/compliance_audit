import hashlib
import json
import sqlite3
from pathlib import Path
from core.models import EvidenceEnvelope, ControlFinding


class LocalEvidenceStore:
    def __init__(self, base_dir: str = "./audit_vault"):
        self.base_path = Path(base_dir)
        self.artifacts_dir = self.base_path / "raw_artifacts"
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.base_path / "audit_index.db"
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS evidence (
                    subject_id TEXT PRIMARY KEY,
                    audit_type TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    artifact_path TEXT NOT NULL,
                    envelope_json TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    control_id TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    evaluated_by TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    citations_json TEXT NOT NULL
                )
            """)

    @staticmethod
    def compute_hash(raw_payload: dict) -> str:
        canonical = json.dumps(raw_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def save_envelope(self, envelope: EvidenceEnvelope) -> None:
        safe_id = envelope.subject_id.replace("/", "_").replace(":", "_")
        artifact_file = self.artifacts_dir / f"{safe_id}_{envelope.sha256_hash[:12]}.json"
        if not artifact_file.exists():
            artifact_file.write_text(json.dumps(envelope.raw_payload, indent=2, default=str), encoding="utf-8")

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """INSERT OR REPLACE INTO evidence 
                   (subject_id, audit_type, collected_at, sha256_hash, artifact_path, envelope_json)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    envelope.subject_id,
                    envelope.audit_type,
                    envelope.collected_at.isoformat(),
                    envelope.sha256_hash,
                    str(artifact_file),
                    envelope.model_dump_json(),
                ),
            )

    def get_envelope(self, subject_id: str) -> EvidenceEnvelope | None:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT envelope_json FROM evidence WHERE subject_id = ?", (subject_id,)
            ).fetchone()
        return EvidenceEnvelope.model_validate_json(row[0]) if row else None

    def list_envelopes(self, audit_type: str) -> list[EvidenceEnvelope]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT envelope_json FROM evidence WHERE audit_type = ?", (audit_type,)
            ).fetchall()
        return [EvidenceEnvelope.model_validate_json(r[0]) for r in rows]

    def save_finding(self, finding: ControlFinding) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """INSERT INTO findings 
                   (control_id, subject_id, status, evaluated_by, rationale, citations_json)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    finding.control_id,
                    finding.subject_id,
                    finding.status,
                    finding.evaluated_by,
                    finding.rationale,
                    json.dumps(finding.citations),
                ),
            )
