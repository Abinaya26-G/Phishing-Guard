
import os
import json
import re
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from .db import init_db, rows, execute, now
from .model import predict_url, load_model
from .features import explain_features


BASE = os.path.dirname(os.path.dirname(__file__))
API_KEY = os.getenv("PHISHING_GUARD_API_KEY", "dev-change-me")

PROJECT_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)

FRONTEND_DIR = os.path.join(PROJECT_ROOT, "frontend")

app = FastAPI(
    title="Phishing Guard API",
    version="0.2.0",
    description="URL-only phishing checking service. Does not fetch submitted URLs."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)

app.mount(
    "/static",
    StaticFiles(directory=FRONTEND_DIR),
    name="static"
)

_cache = {}
_hits = defaultdict(deque)


class CheckRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    source: str = Field(default="dashboard", max_length=40)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value):
        value = value.strip()

        if not re.match(r"^https?://", value, re.I):
            value = "http://" + value

        p = urlsplit(value)

        if not p.hostname or p.scheme not in ("http", "https"):
            raise ValueError("Provide a valid HTTP or HTTPS URL.")

        return value


class ListRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=253)
    list_type: str
    note: str = Field(default="", max_length=300)


class ReportRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    reason: str = Field(min_length=3, max_length=500)


def require_key(key):
    if key != API_KEY:
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid API key."
        )


def rate_limit(request: Request):
    client = request.client.host if request.client else "unknown"
    q = _hits[client]
    now_s = time.time()

    while q and q[0] < now_s - 60:
        q.popleft()

    if len(q) >= 90:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Try again shortly."
        )

    q.append(now_s)


def get_domain(url):
    return (urlsplit(url).hostname or "").lower().rstrip(".")


@app.on_event("startup")
def startup():
    init_db()
    load_model()


@app.get("/", response_class=HTMLResponse)
def dashboard():
    with open(
        os.path.join(FRONTEND_DIR, "index.html"),
        "r",
        encoding="utf-8"
    ) as f:
        return f.read()


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "Phishing Guard",
        "model_loaded": True
    }


@app.post("/api/check")
def check(
    payload: CheckRequest,
    request: Request,
    x_api_key: str = Header(default="")
):
    require_key(x_api_key)
    rate_limit(request)

    url = payload.url
    domain = get_domain(url)

    entries = rows(
        "SELECT list_type,note FROM lists WHERE domain=?",
        (domain,)
    )

    allow = next(
        (x for x in entries if x["list_type"] == "allow"),
        None
    )

    block = next(
        (x for x in entries if x["list_type"] == "block"),
        None
    )

    cache_key = url.lower()

    if allow:
        verdict = "legitimate"
        confidence = 1.0
        reasons = [
            "This domain is on the administrator's allowlist."
        ]
        override = "allowlist"

    elif block:
        verdict = "phishing"
        confidence = 1.0
        reasons = [
            "This domain is on the administrator's blocklist."
        ]
        override = "blocklist"

    elif cache_key in _cache:
        verdict, confidence, reasons = _cache[cache_key]
        override = None

    else:
        pred, confidence, bundle = predict_url(url)

        verdict = "phishing" if pred == 1 else "legitimate"
        reasons = explain_features(url)

        _cache[cache_key] = (
            verdict,
            confidence,
            reasons
        )

        override = None

    execute(
        """
        INSERT INTO verdicts
        (url,verdict,confidence,reasons,source,created_at)
        VALUES(?,?,?,?,?,?)
        """,
        (
            url,
            verdict,
            confidence,
            json.dumps(reasons),
            payload.source,
            now()
        )
    )

    model_version = load_model().get("version", "unknown")

    return {
        "url": url,
        "domain": domain,
        "verdict": verdict,
        "confidence": round(confidence, 4),
        "reasons": reasons,
        "override": override,
        "model_version": model_version
    }


@app.get("/api/verdicts")
def verdicts(
    limit: int = 100,
    x_api_key: str = Header(default="")
):
    require_key(x_api_key)

    limit = min(max(limit, 1), 500)

    result = rows(
        "SELECT * FROM verdicts ORDER BY id DESC LIMIT ?",
        (limit,)
    )

    for r in result:
        r["reasons"] = json.loads(r["reasons"])

    return result


@app.get("/api/stats")
def stats(x_api_key: str = Header(default="")):
    require_key(x_api_key)

    total = rows(
        "SELECT COUNT(*) AS n FROM verdicts"
    )[0]["n"]

    phish = rows(
        "SELECT COUNT(*) AS n FROM verdicts WHERE verdict='phishing'"
    )[0]["n"]

    safe = total - phish

    top = rows(
        """
        SELECT url,COUNT(*) AS n
        FROM verdicts
        WHERE verdict='phishing'
        GROUP BY url
        ORDER BY n DESC
        LIMIT 5
        """
    )

    bundle = load_model()

    return {
        "total": total,
        "phishing": phish,
        "legitimate": safe,
        "top_flagged": top,
        "model_metrics": bundle.get("metrics", {}),
        "model_version": bundle.get("version", "unknown")
    }


@app.get("/api/lists")
def get_lists(x_api_key: str = Header(default="")):
    require_key(x_api_key)

    return rows(
        "SELECT * FROM lists ORDER BY list_type,domain"
    )


@app.post("/api/lists")
def add_list(
    item: ListRequest,
    x_api_key: str = Header(default="")
):
    require_key(x_api_key)

    domain = item.domain.strip().lower()

    if (
        item.list_type not in ("allow", "block")
        or "/" in domain
        or " " in domain
    ):
        raise HTTPException(
            400,
            "Use a domain name and list_type 'allow' or 'block'."
        )

    execute(
        """
        INSERT INTO lists(domain,list_type,note,created_at)
        VALUES(?,?,?,?)
        ON CONFLICT(domain)
        DO UPDATE SET
        list_type=excluded.list_type,
        note=excluded.note
        """,
        (
            domain,
            item.list_type,
            item.note,
            now()
        )
    )

    _cache.clear()

    return {
        "status": "saved",
        "domain": domain,
        "list_type": item.list_type
    }


@app.delete("/api/lists/{item_id}")
def delete_list(
    item_id: int,
    x_api_key: str = Header(default="")
):
    require_key(x_api_key)

    execute(
        "DELETE FROM lists WHERE id=?",
        (item_id,)
    )

    _cache.clear()

    return {"status": "deleted"}


@app.post("/api/reports")
def report(
    item: ReportRequest,
    x_api_key: str = Header(default="")
):
    require_key(x_api_key)

    execute(
        """
        INSERT INTO reports(url,reason,created_at)
        VALUES(?,?,?)
        """,
        (
            item.url,
            item.reason,
            now()
        )
    )

    return {"status": "received"}


@app.get("/api/reports")
def reports(x_api_key: str = Header(default="")):
    require_key(x_api_key)

    return rows(
        "SELECT * FROM reports ORDER BY id DESC LIMIT 100"
    )
