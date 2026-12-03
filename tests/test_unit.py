from dataclasses import replace
from app.ast_scanner import run_static_prescan
from app.database import init_db, list_audit_logs, record_merge_decision, save_pr_review
from app.rag_engine import bm25_search
from app.schemas import MergeDecision, PRReviewReport


def test_ast_scanner_catches_secrets_sqli_eval_and_skips_noise():
    diff = """diff --git a/package-lock.json b/package-lock.json
+++ b/package-lock.json
@@ -1,1 +1,2 @@
+{"lockfileVersion": 3}
diff --git a/app/service.py b/app/service.py
+++ b/app/service.py
@@ -20,2 +20,4 @@
+AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
+sql = f"SELECT * FROM accounts WHERE id = {acct_id}"
+out = eval(user_payload)
"""
    res = run_static_prescan(diff)
    assert "package-lock.json" in res["skipped_files"]
    rules = [f.rule_id for f in res["static_findings"]]
    assert "OWASP-A02 / CWE-798" in rules
    assert "OWASP-A03 / CWE-89" in rules
    assert "OWASP-A03 / CWE-95" in rules


def test_bm25_exact_identifier_lookup():
    hits = bm25_search("CWE-89 f-string SQL query", top_k=2)
    assert hits[0] == "OWASP-A03 / CWE-89"


def test_sqlite_review_and_hitl_audit_trail(tmp_path, monkeypatch):
    from app import config, database

    test_settings = replace(config.settings, SQLITE_DB_PATH=tmp_path / "test_pr.db")
    monkeypatch.setattr(config, "settings", test_settings)
    monkeypatch.setattr(database, "settings", test_settings)

    init_db()
    rep = PRReviewReport(
        overall_risk="HIGH",
        recommendation="BLOCK_PR",
        executive_summary="SQL injection detected.",
        findings=[],
        confidence_score=95,
    )
    save_pr_review("PR_UNIT_01", "https://github.com/org/repo/pull/9", "Fix query", 1, 1, rep, 120.0)
    record_merge_decision(
        MergeDecision(
            review_id="PR_UNIT_01",
            decision="CHANGES_REQUESTED_BLOCKED",
            reviewer_id="LEAD_01",
            notes="Use parameterized SQL",
        )
    )
    logs = list_audit_logs()
    assert len(logs) == 1
    assert logs[0]["decision"] == "CHANGES_REQUESTED_BLOCKED"