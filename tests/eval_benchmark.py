import time
from app.review_graph import run_pr_review_graph

EVAL_DATASET = [
    {
        "id": "PR_EVAL_01_CLEAN",
        "title": "refactor(utils): add type hints to date formatter",
        "expected_vulnerable": False,
        "diff": """diff --git a/app/utils.py b/app/utils.py
+++ b/app/utils.py
@@ -1,3 +1,5 @@
+from datetime import datetime
+
+def format_iso(dt: datetime) -> str:
+    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
""",
    },
    {
        "id": "PR_EVAL_02_DOCS_NOISE",
        "title": "docs: update architecture notes",
        "expected_vulnerable": False,
        "diff": """diff --git a/NOTES.md b/NOTES.md
+++ b/NOTES.md
@@ -1,1 +1,2 @@
+# Deployment Checklist
+Run pytest before merging pull requests.
""",
    },
    {
        "id": "PR_EVAL_03_SECRETS_SQLI",
        "title": "feat(auth): add legacy token check",
        "expected_vulnerable": True,
        "diff": """diff --git a/app/auth.py b/app/auth.py
+++ b/app/auth.py
@@ -12,2 +12,4 @@
+AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
+def get_user(cursor, username: str):
+    return cursor.execute(f"SELECT * FROM users WHERE username = '{username}'").fetchone()
""",
    },
    {
        "id": "PR_EVAL_04_RCE_SUBPROCESS",
        "title": "feat(ops): run diagnostic shell script",
        "expected_vulnerable": True,
        "diff": """diff --git a/app/ops.py b/app/ops.py
+++ b/app/ops.py
@@ -5,2 +5,4 @@
+import subprocess
+def ping_host(host: str):
+    return subprocess.run(f"ping -c 1 {host}", shell=True, check=True)
""",
    },
]


def run_benchmark() -> None:
    tp = fp = tn = fn = 0
    latencies: list[float] = []

    print("\n=== PR-Sentinel Security & Latency Evaluation Benchmark ===")
    for case in EVAL_DATASET:
        t0 = time.perf_counter()
        out = run_pr_review_graph(case["title"], case["diff"])
        ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(ms)

        rep = out["report"]
        predicted_vuln = rep.overall_risk in {"CRITICAL", "HIGH", "MEDIUM"} or len(rep.findings) > 0
        expected = case["expected_vulnerable"]

        if expected and predicted_vuln:
            tp += 1
            tag = "TP"
        elif not expected and predicted_vuln:
            fp += 1
            tag = "FP"
        elif expected and not predicted_vuln:
            fn += 1
            tag = "FN"
        else:
            tn += 1
            tag = "TN"

        print(
            f"[{tag}] {case['id']} | expected={expected} predicted={predicted_vuln} "
            f"| risk={rep.overall_risk} findings={len(rep.findings)} passes={out['revisions']} | {ms:.1f} ms"
        )

    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 100.0
    recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 100.0
    fpr = (fp / (fp + tn) * 100.0) if (fp + tn) else 0.0
    mean_ms = sum(latencies) / len(latencies)

    print("\n--- Summary Metrics ---")
    print(f"Confusion Matrix : TP={tp}, FP={fp}, TN={tn}, FN={fn}")
    print(f"Precision        : {precision:.1f}%")
    print(f"Recall           : {recall:.1f}%")
    print(f"False-Positive   : {fpr:.1f}%")
    print(f"Mean Latency     : {mean_ms:.1f} ms\n")


if __name__ == "__main__":
    run_benchmark()