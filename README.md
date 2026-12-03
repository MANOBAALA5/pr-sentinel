# PR-Sentinel — Autonomous GitHub Pull Request Security, AST & Standards Reviewer

[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Cyclic_Reflection-7C3AED?style=for-the-badge)](https://github.com/langchain-ai/langgraph)
[![FastMCP](https://img.shields.io/badge/FastMCP-MCP_Server-059669?style=for-the-badge)](https://github.com/jlowin/fastmcp)
[![FastAPI](https://img.shields.io/badge/FastAPI-SSE_Streaming-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

**Repository:** [https://github.com/MANOBAALA5/pr-sentinel](https://github.com/MANOBAALA5/pr-sentinel)

**PR-Sentinel** is a multi-agent DevSecOps and code-review platform that audits real public GitHub Pull Requests (or raw unified git diffs) using sub-millisecond Python AST static analysis, Hybrid BM25 + ChromaDB vector search (Reciprocal Rank Fusion), a cyclic **LangGraph** Auditor/Critic workflow, a custom **FastMCP** IDE tool server, and a Human-in-the-Loop (HITL) merge-gate command center.

---

## System Architecture

```text
GitHub Pull Request URL (REST API) or Unified Git Diff
       │
       ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ Tier 1: Sub-Millisecond Deterministic AST & Secret Pre-Scanner (<5 ms)    │
│ • Filters lockfiles/images, tracks exact [L<num>] diff line coordinates   │
│ • Detects AWS keys, hardcoded secrets, SQL f-strings, eval/exec/shell=True│
└──────┬────────────────────────────────────────────────────────────────────┘
       │ Annotated Diff + Grounded Line Map + Static Hits
       ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ Tier 2: Hybrid RAG (BM25 + ChromaDB RRF) + Cyclic LangGraph Workflow      │
│ • ContextBuilder: Fuses lexical BM25 + semantic vector OWASP standards    │
│ • Auditor Node: Synthesizes schema-locked Pydantic PRReviewReport JSON    │
│ • Critic Node: Verifies file paths & [L<num>] citations (loops if invalid)│
└──────┬────────────────────────────────────────────────────────────────────┘
       │ Critic-Approved Report
       ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ Tier 3: Dual Delivery — FastMCP IDE Server + FastAPI SSE HITL Command UI  │
│ • FastMCP: Exposes scan_github_pr & query_security_standards to IDEs      │
│ • FastAPI SSE + SQLite: Live merge gate (Approve Merge vs Block PR)       │
└───────────────────────────────────────────────────────────────────────────┘