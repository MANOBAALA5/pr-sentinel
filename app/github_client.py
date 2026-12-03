import re
from urllib.parse import urlparse
import httpx
from app.config import settings
from app.schemas import PRRequest

_PR_PATH_RE = re.compile(r"^/([^/]+)/([^/]+)/pull/(\d+)(?:/.*)?$")


def parse_github_pr_url(pr_url: str) -> tuple[str, str, int]:
    parsed = urlparse(pr_url.strip())
    if parsed.scheme not in ("http", "https") or parsed.netloc.lower() != "github.com":
        raise ValueError("Invalid PR URL: only public https://github.com/<owner>/<repo>/pull/<number> URLs are allowed.")
    match = _PR_PATH_RE.match(parsed.path)
    if not match:
        raise ValueError("URL must match https://github.com/<owner>/<repo>/pull/<number>.")
    owner, repo, pr_num = match.group(1), match.group(2), int(match.group(3))
    return owner, repo, pr_num


def fetch_pr_payload(req: PRRequest) -> dict:
    """Fetches PR metadata and unified diff from GitHub REST API or normalizes a raw diff."""
    if req.raw_diff and req.raw_diff.strip():
        diff_text = req.raw_diff.strip()
        files = re.findall(r"^\+\+\+ b/(.+)$", diff_text, flags=re.MULTILINE)
        return {
            "pr_url": req.pr_url or "manual://raw-diff",
            "pr_title": req.pr_title.strip() or "Manual Diff Submission",
            "files_changed": max(len(set(files)), 1),
            "diff_text": diff_text[: settings.MAX_DIFF_CHARS],
        }

    owner, repo, pr_num = parse_github_pr_url(req.pr_url or "")
    api_url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_num}"
    base_headers = {
        "User-Agent": "PR-Sentinel-Security-Reviewer",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if settings.GITHUB_TOKEN:
        base_headers["Authorization"] = f"Bearer {settings.GITHUB_TOKEN}"

    with httpx.Client(timeout=15.0, follow_redirects=True) as client:
        meta_res = client.get(api_url, headers={**base_headers, "Accept": "application/vnd.github+json"})
        if meta_res.status_code == 404:
            raise ValueError(f"GitHub PR not found or private: {owner}/{repo}#{pr_num}")
        if meta_res.status_code == 403:
            raise ValueError("GitHub API rate limit reached. Add GITHUB_TOKEN in .env or paste raw diff.")
        meta_res.raise_for_status()
        meta = meta_res.json()

        diff_res = client.get(api_url, headers={**base_headers, "Accept": "application/vnd.github.v3.diff"})
        diff_res.raise_for_status()
        diff_text = diff_res.text

    if len(diff_text) > settings.MAX_DIFF_CHARS:
        diff_text = diff_text[: settings.MAX_DIFF_CHARS] + "\n... [DIFF TRUNCATED FOR CONTEXT BUDGET] ..."

    return {
        "pr_url": f"https://github.com/{owner}/{repo}/pull/{pr_num}",
        "pr_title": meta.get("title", f"PR #{pr_num}"),
        "files_changed": int(meta.get("changed_files", 1)),
        "diff_text": diff_text,
    } 

