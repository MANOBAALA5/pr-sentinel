import ast
import re
from pathlib import Path
from app.schemas import StaticFinding

IGNORED_EXTENSIONS = {".lock", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".pdf", ".woff", ".woff2", ".md"}
IGNORED_FILENAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock"}

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_SECRET_PATTERNS = [
    ("OWASP-A02 / CWE-798", "CRITICAL", re.compile(r"AKIA[0-9A-Z]{16}"), "Hardcoded AWS Access Key ID detected."),
    (
        "OWASP-A02 / CWE-798",
        "CRITICAL",
        re.compile(r"""(?i)(?:api_key|secret_key|password|token|private_key)\s*=\s*['"][^'"]{8,}['"]"""),
        "Hardcoded credential or API secret literal detected.",
    ),
    (
        "OWASP-A03 / CWE-89",
        "HIGH",
        re.compile(r"""(?i)f['"](?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{[^}]+\}"""),
        "Dynamic SQL query constructed via Python f-string interpolation.",
    ),
]


def parse_unified_diff(diff_text: str) -> dict:
    """Parses unified diff into code hunks, exact added line numbers, and filtered noise files."""
    current_file: str | None = None
    current_line = 0
    skipped_files: list[str] = []
    added_lines_by_file: dict[str, list[tuple[int, str]]] = {}
    filtered_chunks: list[str] = []
    skip_current = False

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            current_file = None
            skip_current = False
            continue

        if raw_line.startswith("+++ b/"):
            rel_path = raw_line[6:].strip()
            p = Path(rel_path)
            if p.name in IGNORED_FILENAMES or p.suffix.lower() in IGNORED_EXTENSIONS:
                skipped_files.append(rel_path)
                skip_current = True
                current_file = None
            else:
                skip_current = False
                current_file = rel_path
                added_lines_by_file.setdefault(current_file, [])
                filtered_chunks.append(f"=== FILE: {current_file} ===")
            continue

        if skip_current or not current_file:
            continue

        hunk_match = _HUNK_RE.match(raw_line)
        if hunk_match:
            current_line = int(hunk_match.group(1))
            filtered_chunks.append(raw_line)
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            code_line = raw_line[1:]
            added_lines_by_file[current_file].append((current_line, code_line))
            filtered_chunks.append(f"+ [L{current_line}] {code_line}")
            current_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            filtered_chunks.append(raw_line)
        elif raw_line.startswith(" "):
            current_line += 1

    return {
        "added_lines_by_file": added_lines_by_file,
        "skipped_files": skipped_files,
        "annotated_diff": "\n".join(filtered_chunks),
    }


def _scan_python_ast(file_path: str, added_lines: list[tuple[int, str]]) -> list[StaticFinding]:
    """Parses added Python lines via Python AST to detect dangerous function calls."""
    findings: list[StaticFinding] = []
    if not file_path.endswith(".py") or not added_lines:
        return findings

    line_map = {idx: line_no for idx, (line_no, _) in enumerate(added_lines, start=1)}
    source_snippet = "\n".join(code for _, code in added_lines)
    try:
        tree = ast.parse(source_snippet)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        orig_line = line_map.get(getattr(node, "lineno", 1), added_lines[0][0])
        snippet = added_lines[getattr(node, "lineno", 1) - 1][1].strip()

        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            findings.append(
                StaticFinding(
                    file_path=file_path,
                    line_number=orig_line,
                    rule_id="OWASP-A03 / CWE-95",
                    severity="CRITICAL",
                    snippet=snippet,
                    description=f"Arbitrary code execution sink '{node.func.id}()' detected via AST.",
                )
            )
        elif isinstance(node.func, ast.Attribute):
            if node.func.attr == "loads" and getattr(node.func.value, "id", "") == "pickle":
                findings.append(
                    StaticFinding(
                        file_path=file_path,
                        line_number=orig_line,
                        rule_id="OWASP-A08 / CWE-502",
                        severity="HIGH",
                        snippet=snippet,
                        description="Insecure deserialization via pickle.loads() detected via AST.",
                    )
                )
            elif getattr(node.func.value, "id", "") == "subprocess":
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(
                            StaticFinding(
                                file_path=file_path,
                                line_number=orig_line,
                                rule_id="OWASP-A03 / CWE-78",
                                severity="CRITICAL",
                                snippet=snippet,
                                description="OS command injection risk: subprocess called with shell=True.",
                            )
                        )
    return findings


def run_static_prescan(diff_text: str) -> dict:
    """Runs sub-millisecond deterministic regex + Python AST scan over a unified diff."""
    parsed = parse_unified_diff(diff_text)
    findings: list[StaticFinding] = []

    for file_path, added_lines in parsed["added_lines_by_file"].items():
        for line_no, code in added_lines:
            for rule_id, severity, pattern, desc in _SECRET_PATTERNS:
                if pattern.search(code):
                    findings.append(
                        StaticFinding(
                            file_path=file_path,
                            line_number=line_no,
                            rule_id=rule_id,
                            severity=severity,
                            snippet=code.strip(),
                            description=desc,
                        )
                    )
        findings.extend(_scan_python_ast(file_path, added_lines))

    return {
        "static_findings": findings,
        "added_lines_by_file": parsed["added_lines_by_file"],
        "skipped_files": parsed["skipped_files"],
        "annotated_diff": parsed["annotated_diff"],
    }