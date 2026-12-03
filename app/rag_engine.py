import re
import chromadb
from google import genai
from rank_bm25 import BM25Okapi
from app.config import settings

SECURITY_STANDARDS = [
    {
        "id": "OWASP-A01 / CWE-22",
        "title": "Broken Access Control & Path Traversal",
        "text": (
            "OWASP-A01 / CWE-22 (Broken Access Control & Path Traversal): "
            "Never pass untrusted user input directly into file paths (open, Path, os.path.join) without resolving and verifying it stays inside an allowed base directory. "
            "Enforce explicit role/ownership checks before reading, modifying, or deleting resources."
        ),
    },
    {
        "id": "OWASP-A02 / CWE-798",
        "title": "Hardcoded Credentials & Secret Exposure",
        "text": (
            "OWASP-A02 / CWE-798 (Hardcoded Credentials & Cryptographic Failures): "
            "Never hardcode API keys, AWS access keys, JWT secrets, passwords, or private tokens in source code or config files. "
            "Load all secrets via environment variables or a secret manager, and use strong hashing (bcrypt/argon2) instead of MD5 or SHA1."
        ),
    },
    {
        "id": "OWASP-A03 / CWE-89",
        "title": "SQL & Command Injection",
        "text": (
            "OWASP-A03 / CWE-89 / CWE-78 (Injection Flaws): "
            "Never build SQL queries using f-strings, % formatting, or string concatenation (+); always use parameterized placeholders (?, %s). "
            "Never pass untrusted input to eval(), exec(), pickle.loads(), or subprocess calls with shell=True."
        ),
    },
    {
        "id": "OWASP-A05 / CWE-79",
        "title": "Cross-Site Scripting (XSS) & Unsafe HTML",
        "text": (
            "OWASP-A05 / CWE-79 (Cross-Site Scripting & Security Misconfiguration): "
            "Never assign untrusted strings to innerHTML, dangerouslySetInnerHTML, or document.write; use textContent or context-aware escaping. "
            "Disable debug mode (DEBUG=False) and wildcard CORS origins in production."
        ),
    },
    {
        "id": "OWASP-A10 / CWE-918",
        "title": "Server-Side Request Forgery (SSRF)",
        "text": (
            "OWASP-A10 / CWE-918 (Server-Side Request Forgery): "
            "Validate and allowlist outbound URLs before passing user-supplied links to httpx, requests, or urllib. "
            "Block private loopback and cloud metadata IP ranges (127.0.0.1, 169.254.169.254) and enforce strict request timeouts."
        ),
    },
    {
        "id": "ENG-STD-01",
        "title": "Python Reliability, Error Handling & Async Safety",
        "text": (
            "ENG-STD-01 (Engineering Reliability & Async Standards): "
            "Avoid bare except clauses that silently swallow exceptions; catch specific exceptions and log context. "
            "In FastAPI async endpoints, never call blocking I/O (time.sleep, synchronous HTTP/DB calls) directly on the event loop without asyncio.to_thread."
        ),
    },
]

_client = genai.Client(api_key=settings.GEMINI_API_KEY)
_chroma = chromadb.PersistentClient(path=str(settings.CHROMA_DIR))


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_]+", text.lower())


_BM25_CORPUS = [_tokenize(f"{item['id']} {item['title']} {item['text']}") for item in SECURITY_STANDARDS]
_BM25_INDEX = BM25Okapi(_BM25_CORPUS)
_DOC_BY_ID = {item["id"]: item for item in SECURITY_STANDARDS}


def _embed_text(text: str) -> list[float]:
    res = _client.models.embed_content(model=settings.EMBED_MODEL, contents=text)
    return res.embeddings[0].values


def get_standards_collection():
    collection = _chroma.get_or_create_collection(
        name="pr_security_standards",
        metadata={"hnsw:space": "cosine"},
    )
    if collection.count() == 0:
        collection.add(
            ids=[item["id"] for item in SECURITY_STANDARDS],
            documents=[item["text"] for item in SECURITY_STANDARDS],
            embeddings=[_embed_text(item["text"]) for item in SECURITY_STANDARDS],
        )
    return collection


def bm25_search(query: str, top_k: int = 4) -> list[str]:
    tokens = _tokenize(query)
    if not tokens:
        return [item["id"] for item in SECURITY_STANDARDS[:top_k]]
    scores = _BM25_INDEX.get_scores(tokens)
    ranked = sorted(
        zip([item["id"] for item in SECURITY_STANDARDS], scores),
        key=lambda x: x[1],
        reverse=True,
    )
    return [doc_id for doc_id, score in ranked[:top_k] if score > 0]


def vector_search(query: str, top_k: int = 4) -> list[str]:
    collection = get_standards_collection()
    query_vec = _embed_text(query)
    results = collection.query(query_embeddings=[query_vec], n_results=top_k)
    return list(results["ids"][0])


def hybrid_search_standards(query: str, top_k: int = 3, rrf_k: int = 60) -> list[dict]:
    """Fuses BM25 lexical ranks and ChromaDB dense vector ranks via Reciprocal Rank Fusion."""
    lexical_ids = bm25_search(query, top_k=len(SECURITY_STANDARDS))
    semantic_ids = vector_search(query, top_k=len(SECURITY_STANDARDS))

    rrf_scores: dict[str, float] = {}
    for rank, doc_id in enumerate(lexical_ids, start=1):
        rrf_scores[doc_id] = rrf_scores.get(doc_id, 0.0) + (1.0 / (rrf_k + rank))
    for rank, doc_id in enumerate(semantic_ids, start=1):
        rrf_scores[doc_id] = rrf_scores.get(doc_id, 0.0) + (1.0 / (rrf_k + rank))

    sorted_ids = sorted(rrf_scores.keys(), key=lambda d: rrf_scores[d], reverse=True)[:top_k]
    return [
        {
            "rule_id": doc_id,
            "title": _DOC_BY_ID[doc_id]["title"],
            "rrf_score": round(rrf_scores[doc_id], 5),
            "content": _DOC_BY_ID[doc_id]["text"],
        }
        for doc_id in sorted_ids
    ]