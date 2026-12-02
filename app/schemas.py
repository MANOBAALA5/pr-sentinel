from typing import Literal
from pydantic import BaseModel, Field, model_validator


class PRRequest(BaseModel):
    pr_url: str | None = Field(default=None, description="Public GitHub Pull Request URL")
    raw_diff: str | None = Field(default=None, description="Raw unified git diff text")
    pr_title: str = Field(default="Manual Diff Submission")

    @model_validator(mode="after")
    def validate_source(self) -> "PRRequest":
        has_url = bool(self.pr_url and self.pr_url.strip())
        has_diff = bool(self.raw_diff and self.raw_diff.strip())
        if not has_url and not has_diff:
            raise ValueError("Provide either a public GitHub pr_url or non-empty raw_diff.")
        return self


class StaticFinding(BaseModel):
    file_path: str
    line_number: int = Field(..., ge=1)
    rule_id: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    snippet: str
    description: str


class SecurityFinding(BaseModel):
    file_path: str = Field(description="Relative file path in the PR diff.")
    line_number: int = Field(..., ge=1, description="1-indexed line number in the modified file.")
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    category: Literal["SECURITY", "BUG_RISK", "PERFORMANCE", "STANDARDS"]
    rule_citation: str = Field(description="Exact OWASP, CWE, or internal standard ID (e.g., OWASP-A03 / CWE-89).")
    issue_summary: str = Field(description="Concise technical explanation of the vulnerability or defect.")
    suggested_fix: str = Field(description="Concrete, minimal code fix or remediation.")


class PRReviewReport(BaseModel):
    overall_risk: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"]
    recommendation: Literal["BLOCK_PR", "REQUEST_CHANGES", "APPROVE_WITH_COMMENTS", "APPROVE"]
    executive_summary: str = Field(description="Concise 1-2 sentence summary for the PR author and tech lead.")
    findings: list[SecurityFinding] = Field(default_factory=list)
    confidence_score: int = Field(..., ge=0, le=100)


class MergeDecision(BaseModel):
    review_id: str
    decision: Literal["MERGE_APPROVED", "CHANGES_REQUESTED_BLOCKED"]
    reviewer_id: str = Field(default="TECH_LEAD_01")
    notes: str = Field(default="")