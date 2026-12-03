import json
import sqlite3
from datetime import datetime, timezone
from app.config import settings
from app.schemas import MergeDecision, PRReviewReport


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(settings.SQLITE_DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    settings.ensure_dirs()
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS pr_reviews (
                review_id TEXT PRIMARY KEY,
                pr_url TEXT NOT NULL,
                pr_title TEXT NOT NULL,
                files_changed INTEGER NOT NULL,
                static_findings_count INTEGER NOT NULL,
                overall_risk TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                status TEXT NOT NULL,
                report_json TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                review_id TEXT NOT NULL,
                file_path TEXT NOT NULL,
                line_number INTEGER NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                rule_citation TEXT NOT NULL,
                issue_summary TEXT NOT NULL,
                suggested_fix TEXT NOT NULL,
                FOREIGN KEY (review_id) REFERENCES pr_reviews(review_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                review_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                reviewer_id TEXT NOT NULL,
                notes TEXT NOT NULL,
                decided_at TEXT NOT NULL,
                FOREIGN KEY (review_id) REFERENCES pr_reviews(review_id) ON DELETE CASCADE
            );
            """
        )


def save_pr_review(
    review_id: str,
    pr_url: str,
    pr_title: str,
    files_changed: int,
    static_findings_count: int,
    report: PRReviewReport,
    latency_ms: float,
) -> dict:
    created_at = datetime.now(timezone.utc).isoformat()
    status = "AUTO_CLEARED" if report.overall_risk == "CLEAN" else "PENDING_REVIEW"

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO pr_reviews (
                review_id, pr_url, pr_title, files_changed, static_findings_count,
                overall_risk, recommendation, status, report_json, latency_ms, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                review_id,
                pr_url,
                pr_title,
                files_changed,
                static_findings_count,
                report.overall_risk,
                report.recommendation,
                status,
                report.model_dump_json(),
                round(latency_ms, 2),
                created_at,
            ),
        )
        for item in report.findings:
            conn.execute(
                """
                INSERT INTO findings (
                    review_id, file_path, line_number, severity, category,
                    rule_citation, issue_summary, suggested_fix
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    item.file_path,
                    item.line_number,
                    item.severity,
                    item.category,
                    item.rule_citation,
                    item.issue_summary,
                    item.suggested_fix,
                ),
            )
    return get_review_detail(review_id)


def get_review_detail(review_id: str) -> dict | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM pr_reviews WHERE review_id = ?", (review_id,)
        ).fetchone()
        if not row:
            return None
        record = dict(row)
        record["report"] = json.loads(record.pop("report_json"))
        return record


def list_recent_reviews(limit: int = 20) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT review_id, pr_url, pr_title, files_changed, static_findings_count,
                   overall_risk, recommendation, status, latency_ms, created_at
            FROM pr_reviews
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def record_merge_decision(decision: MergeDecision) -> dict:
    decided_at = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT review_id FROM pr_reviews WHERE review_id = ?",
            (decision.review_id,),
        ).fetchone()
        if not existing:
            raise ValueError(f"Review ID '{decision.review_id}' not found.")

        conn.execute(
            "UPDATE pr_reviews SET status = ? WHERE review_id = ?",
            (decision.decision, decision.review_id),
        )
        conn.execute(
            """
            INSERT INTO audit_logs (review_id, decision, reviewer_id, notes, decided_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                decision.review_id,
                decision.decision,
                decision.reviewer_id,
                decision.notes,
                decided_at,
            ),
        )
    return {
        "review_id": decision.review_id,
        "status": decision.decision,
        "reviewer_id": decision.reviewer_id,
        "notes": decision.notes,
        "decided_at": decided_at,
    }


def list_audit_logs(limit: int = 20) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT a.id, a.review_id, p.pr_title, a.decision, a.reviewer_id, a.notes, a.decided_at
            FROM audit_logs a
            JOIN pr_reviews p ON a.review_id = p.review_id
            ORDER BY a.id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows] 