import uuid
from fastmcp import FastMCP
from app.database import init_db, list_recent_reviews, save_pr_review
from app.github_client import fetch_pr_payload
from app.rag_engine import hybrid_search_standards
from app.review_graph import run_pr_review_graph
from app.schemas import PRRequest

mcp = FastMCP("PR-Sentinel-Security-Reviewer")


@mcp.tool()
def scan_github_pr(pr_url: str = "", raw_diff: str = "", pr_title: str = "MCP PR Review") -> dict:
    """
    Runs PR-Sentinel's AST pre-scanner, Hybrid OWASP RAG, and cyclic LangGraph Auditor/Critic
    on a public GitHub Pull Request URL or raw unified git diff, and persists the verdict.
    """
    init_db()
    req = PRRequest(pr_url=pr_url or None, raw_diff=raw_diff or None, pr_title=pr_title)
    payload = fetch_pr_payload(req)
    result = run_pr_review_graph(payload["pr_title"], payload["diff_text"])

    review_id = f"PR_{uuid.uuid4().hex[:8].upper()}"
    saved = save_pr_review(
        review_id=review_id,
        pr_url=payload["pr_url"],
        pr_title=payload["pr_title"],
        files_changed=payload["files_changed"],
        static_findings_count=len(result["static_findings"]),
        report=result["report"],
        latency_ms=result["latency_ms"],
    )
    return {
        "review_id": review_id,
        "status": saved["status"],
        "revisions": result["revisions"],
        "trace_log": result["trace_log"],
        "report": result["report"].model_dump(),
    }


@mcp.tool()
def query_security_standards(query: str, top_k: int = 3) -> list[dict]:
    """Queries OWASP Top-10 and internal engineering standards using Hybrid BM25 + Vector RRF."""
    return hybrid_search_standards(query=query, top_k=top_k)


@mcp.tool()
def get_recent_pr_reviews(limit: int = 10) -> list[dict]:
    """Fetches recent PR-Sentinel security review records and HITL merge gate statuses."""
    init_db()
    return list_recent_reviews(limit=limit)


if __name__ == "__main__":
    mcp.run()