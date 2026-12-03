import asyncio
import json
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from app.database import (
    get_review_detail,
    init_db,
    list_audit_logs,
    list_recent_reviews,
    record_merge_decision,
    save_pr_review,
)
from app.github_client import fetch_pr_payload
from app.review_graph import run_pr_review_graph
from app.schemas import MergeDecision, PRRequest

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
_subscribers: set[asyncio.Queue] = set()

SAMPLE_VULNERABLE_DIFF = """diff --git a/app/payments_api.py b/app/payments_api.py
+++ b/app/payments_api.py
@@ -18,3 +18,7 @@
+STRIPE_LIVE_SECRET = "demo_hardcoded_secret_12345"
+
+def fetch_invoice(cursor, invoice_id: str):
+    query = f"SELECT * FROM invoices WHERE id = '{invoice_id}'"
+    return cursor.execute(query).fetchone()
+
+def run_custom_rule(expr: str):
+    return eval(expr)
"""


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="PR-Sentinel — Autonomous GitHub PR Security & AST Reviewer",
    description="LangGraph cyclic code auditor + Hybrid OWASP RAG + FastMCP + HITL Merge Gate.",
    version="1.0.0",
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


async def _broadcast(event_name: str, payload: dict) -> None:
    msg = f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
    for q in list(_subscribers):
        try:
            q.put_nowait(msg)
        except asyncio.QueueFull:
            pass


def _run_full_review_sync(req: PRRequest) -> dict:
    payload = fetch_pr_payload(req)
    graph_out = run_pr_review_graph(payload["pr_title"], payload["diff_text"])
    review_id = f"PR_{uuid.uuid4().hex[:8].upper()}"

    saved = save_pr_review(
        review_id=review_id,
        pr_url=payload["pr_url"],
        pr_title=payload["pr_title"],
        files_changed=payload["files_changed"],
        static_findings_count=len(graph_out["static_findings"]),
        report=graph_out["report"],
        latency_ms=graph_out["latency_ms"],
    )
    return {
        "review": saved,
        "static_findings": [f.model_dump() for f in graph_out["static_findings"]],
        "skipped_files": graph_out["skipped_files"],
        "trace_log": graph_out["trace_log"],
        "revisions": graph_out["revisions"],
    }


@app.get("/")
def serve_index():
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "pr-sentinel"}


@app.get("/api/sample-diff")
def get_sample_diff():
    return {
        "pr_title": "feat(payments): add invoice lookup and dynamic discount evaluator",
        "raw_diff": SAMPLE_VULNERABLE_DIFF,
    }


@app.get("/api/state")
def get_dashboard_state():
    reviews = list_recent_reviews(limit=20)
    latest_detail = get_review_detail(reviews[0]["review_id"]) if reviews else None
    return {
        "reviews": reviews,
        "latest_detail": latest_detail,
        "audit_logs": list_audit_logs(limit=20),
    }


@app.get("/api/reviews/{review_id}")
def get_single_review(review_id: str):
    detail = get_review_detail(review_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Review '{review_id}' not found.")
    return detail


@app.post("/api/reviews/scan")
async def scan_pull_request(req: PRRequest):
    try:
        result = await asyncio.to_thread(_run_full_review_sync, req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"PR review pipeline failed: {exc}")

    await _broadcast(
        "review_completed",
        {
            "review_id": result["review"]["review_id"],
            "overall_risk": result["review"]["overall_risk"],
            "status": result["review"]["status"],
        },
    )
    return result


@app.post("/api/decisions")
async def submit_merge_decision(decision: MergeDecision):
    try:
        recorded = record_merge_decision(decision)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    await _broadcast("decision_applied", recorded)
    return recorded


@app.get("/api/stream")
async def stream_events(request: Request):
    queue: asyncio.Queue = asyncio.Queue(maxsize=50)
    _subscribers.add(queue)

    async def event_generator():
        try:
            yield "event: connected\ndata: {\"status\": \"connected\"}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield msg
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
        finally:
            _subscribers.discard(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )