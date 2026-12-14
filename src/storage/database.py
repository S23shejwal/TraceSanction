import json
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional

from src.models.schemas import GovernanceDecision


class AuditDatabase:
    """SQLite repository for TraceSanction audit decisions and tool governance overrides."""

    def __init__(self, db_path: str | Path = "data/tracesanction.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_tables()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_tables(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    user_email TEXT NOT NULL,
                    department TEXT NOT NULL,
                    dest_domain TEXT NOT NULL,
                    is_ai_traffic INTEGER NOT NULL,
                    tool_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    approval_status TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    action TEXT NOT NULL,
                    dlp_count INTEGER NOT NULL,
                    decision_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tool_overrides (
                    tool_name TEXT PRIMARY KEY,
                    approval_status TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

    def save_decisions(self, decisions: List[GovernanceDecision]) -> int:
        if not decisions:
            return 0
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO audit_events (
                    event_id, timestamp, user_email, department, dest_domain,
                    is_ai_traffic, tool_name, category, approval_status,
                    risk_score, severity, action, dlp_count, decision_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        d.event_id,
                        d.timestamp.isoformat(),
                        d.user_email,
                        d.department,
                        d.dest_domain,
                        1 if d.ai_match.is_ai_traffic else 0,
                        d.ai_match.tool_name,
                        d.ai_match.category,
                        d.ai_match.approval_status.value,
                        d.risk_score,
                        d.severity.value,
                        d.action.value,
                        len(d.dlp_findings),
                        d.model_dump_json(),
                    )
                    for d in decisions
                ],
            )
        return len(decisions)

    def get_decisions(
        self,
        ai_only: bool = False,
        action_filter: Optional[str] = None,
        limit: int = 500,
    ) -> List[dict]:
        query = "SELECT decision_json FROM audit_events WHERE 1=1"
        params: list = []
        if ai_only:
            query += " AND is_ai_traffic = 1"
        if action_filter and action_filter != "ALL":
            query += " AND action = ?"
            params.append(action_filter)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [json.loads(r["decision_json"]) for r in rows]

    def get_inventory_summary(self) -> List[dict]:
        """Aggregate discovered AI tools with request counts, max risk, and leak counts."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    a.tool_name,
                    a.category,
                    COALESCE(o.approval_status, a.approval_status) AS approval_status,
                    COUNT(*) AS event_count,
                    COUNT(DISTINCT a.user_email) AS unique_users,
                    MAX(a.risk_score) AS max_risk_score,
                    SUM(CASE WHEN a.dlp_count > 0 THEN 1 ELSE 0 END) AS leak_events
                FROM audit_events a
                LEFT JOIN tool_overrides o ON a.tool_name = o.tool_name
                WHERE a.is_ai_traffic = 1
                GROUP BY a.tool_name, a.category, COALESCE(o.approval_status, a.approval_status)
                ORDER BY max_risk_score DESC, event_count DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def set_tool_status(self, tool_name: str, approval_status: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tool_overrides (tool_name, approval_status, updated_at)
                VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(tool_name) DO UPDATE SET
                    approval_status = excluded.approval_status,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (tool_name, approval_status),
            )

    def get_metrics(self) -> Dict[str, int]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN is_ai_traffic = 1 THEN 1 ELSE 0 END) AS ai_events,
                    SUM(CASE WHEN is_ai_traffic = 1 AND approval_status != 'sanctioned' THEN 1 ELSE 0 END) AS shadow_ai_events,
                    SUM(CASE WHEN dlp_count > 0 THEN 1 ELSE 0 END) AS dlp_leak_events,
                    SUM(CASE WHEN action = 'BLOCK' THEN 1 ELSE 0 END) AS blocked_events
                FROM audit_events
                """
            ).fetchone()
        return {k: int(row[k] or 0) for k in row.keys()}

    def clear_all(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM audit_events")
            conn.execute("DELETE FROM tool_overrides")


            