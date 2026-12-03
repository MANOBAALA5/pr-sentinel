import time
from typing import TypedDict
from google import genai
from google.genai import errors, types
from langgraph.graph import END, START, StateGraph
from app.ast_scanner import run_static_prescan
from app.config import settings
from app.rag_engine import hybrid_search_standards
from app.schemas import PRReviewReport, StaticFinding

_client = genai.Client(api_key=settings.GEMINI_API_KEY)


class ReviewGraphState(TypedDict):
    pr_title: str
    diff_text: str
    annotated_diff: str
    added_lines_by_file: dict[str, list[tuple[int, str]]]
    skipped_files: list[str]
    static_findings: list[dict]
    retrieved_standards: list[dict]
    draft_report: dict | None
    critique_notes: list[str]
    revision_count: int
    trace_log: list[str]


def _call_structured_gemini(prompt: str) -> PRReviewReport:
    last_err: Exception | None = None
    for model_name in settings.CHAT_MODELS:
        try:
            res = _client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.0,
                    response_mime_type="application/json",
                    response_schema=PRReviewReport,
                ),
            )
            return PRReviewReport.model_validate_json(res.text)
        except errors.APIError as exc:
            last_err = exc
            if exc.code in {404, 429, 500, 503}:
                continue
            raise
    raise RuntimeError(f"All Gemini models failed: {last_err}")


def context_builder_node(state: ReviewGraphState) -> dict:
    prescan = run_static_prescan(state["diff_text"])
    static_dicts = [f.model_dump() for f in prescan["static_findings"]]
    rag_query = f"{state['pr_title']} {prescan['annotated_diff'][:1200]}"
    standards = hybrid_search_standards(rag_query, top_k=3)
    return {
        "annotated_diff": prescan["annotated_diff"],
        "added_lines_by_file": prescan["added_lines_by_file"],
        "skipped_files": prescan["skipped_files"],
        "static_findings": static_dicts,
        "retrieved_standards": standards,
        "revision_count": 0,
        "critique_notes": [],
        "trace_log": [
            f"ContextBuilder: parsed {len(prescan['added_lines_by_file'])} code files, "
            f"{len(static_dicts)} static AST/regex hits, {len(standards)} Hybrid RAG rules."
        ],
    }


def auditor_node(state: ReviewGraphState) -> dict:
    rev = state.get("revision_count", 0)
    critique_block = ""
    if state.get("critique_notes"):
        critique_block = (
            "\nPREVIOUS CRITIC FEEDBACK (YOU MUST FIX ALL OF THESE):\n- "
            + "\n- ".join(state["critique_notes"])
        )

    prompt = f"""You are a Principal AppSec & Code Quality Auditor reviewing a Pull Request.
PR Title: {state['pr_title']}

DETERMINISTIC AST & SECRET PRE-SCANNER HITS (MUST BE INCLUDED IF VALID):
{state['static_findings']}

RETRIEVED OWASP & ENGINEERING STANDARDS (HYBRID BM25 + VECTOR RAG):
{state['retrieved_standards']}

ANNOTATED CODE DIFF (Only cite file paths and [L<number>] line numbers present below):
{state['annotated_diff'] or '[No modified source code lines found]'}
{critique_block}

Rules:
1. Every finding MUST reference an exact file_path and 1-indexed line_number shown as [L<num>] in the diff.
2. Cite the exact rule_citation (e.g., OWASP-A02 / CWE-798, OWASP-A03 / CWE-89, ENG-STD-01).
3. If no security, bug, or standard issues exist, return overall_risk='CLEAN', recommendation='APPROVE', and findings=[].
"""
    report = _call_structured_gemini(prompt)
    trace = list(state.get("trace_log", []))
    trace.append(
        f"Auditor (pass {rev + 1}): emitted {len(report.findings)} findings, "
        f"risk={report.overall_risk}, rec={report.recommendation}."
    )
    return {
        "draft_report": report.model_dump(),
        "revision_count": rev + 1,
        "trace_log": trace,
    }


def critic_node(state: ReviewGraphState) -> dict:
    report = PRReviewReport.model_validate(state["draft_report"])
    valid_map = {
        fp: {line_no for line_no, _ in lines}
        for fp, lines in state["added_lines_by_file"].items()
    }
    issues: list[str] = []

    for f in report.findings:
        if f.file_path not in valid_map:
            issues.append(f"Hallucinated file_path '{f.file_path}' not present in PR diff.")
        elif valid_map[f.file_path] and f.line_number not in valid_map[f.file_path]:
            allowed = sorted(valid_map[f.file_path])[:10]
            issues.append(
                f"Invalid line_number {f.line_number} for '{f.file_path}'. Valid added lines: {allowed}."
            )
        if not f.rule_citation.strip():
            issues.append(f"Missing rule_citation on finding in '{f.file_path}' line {f.line_number}.")

    if state["static_findings"] and len(report.findings) == 0:
        issues.append("Static AST/secret scanner detected confirmed issues, but findings list is empty.")

    trace = list(state.get("trace_log", []))
    if issues:
        trace.append(f"Critic (rev {state['revision_count']}): REJECTED -> {issues}")
    else:
        trace.append(f"Critic (rev {state['revision_count']}): APPROVED all line citations & rules.")

    return {"critique_notes": issues, "trace_log": trace}


def should_continue(state: ReviewGraphState) -> str:
    if state.get("critique_notes") and state.get("revision_count", 0) < settings.MAX_REVISIONS:
        return "auditor"
    return END


_builder = StateGraph(ReviewGraphState)
_builder.add_node("context_builder", context_builder_node)
_builder.add_node("auditor", auditor_node)
_builder.add_node("critic", critic_node)
_builder.add_edge(START, "context_builder")
_builder.add_edge("context_builder", "auditor")
_builder.add_edge("auditor", "critic")
_builder.add_conditional_edges("critic", should_continue, {"auditor": "auditor", END: END})
review_workflow = _builder.compile()


def run_pr_review_graph(pr_title: str, diff_text: str) -> dict:
    """Executes the cyclic LangGraph PR security review workflow with wall-clock telemetry."""
    t0 = time.perf_counter()
    final_state = review_workflow.invoke(
        {
            "pr_title": pr_title,
            "diff_text": diff_text,
            "annotated_diff": "",
            "added_lines_by_file": {},
            "skipped_files": [],
            "static_findings": [],
            "retrieved_standards": [],
            "draft_report": None,
            "critique_notes": [],
            "revision_count": 0,
            "trace_log": [],
        }
    )
    latency_ms = (time.perf_counter() - t0) * 1000.0
    report = PRReviewReport.model_validate(final_state["draft_report"])
    static_objs = [StaticFinding.model_validate(item) for item in final_state["static_findings"]]
    return {
        "report": report,
        "static_findings": static_objs,
        "skipped_files": final_state["skipped_files"],
        "trace_log": final_state["trace_log"],
        "revisions": final_state["revision_count"],
        "latency_ms": round(latency_ms, 2),
    }