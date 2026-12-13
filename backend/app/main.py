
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


# --------------------------------------------------
# ENVIRONMENT CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)

ENV_FILE = os.path.join(PROJECT_ROOT, ".env")


def load_env_file():
    if not os.path.isfile(ENV_FILE):
        return

    with open(ENV_FILE, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")

            if key and key not in os.environ:
                os.environ[key] = value


load_env_file()

API_KEY = os.getenv("PHISHING_GUARD_API_KEY", "").strip()

if not API_KEY or API_KEY == "dev-change-me":
    raise RuntimeError(
        "Set a strong PHISHING_GUARD_API_KEY in the project .env file."
    )


FRONTEND_DIR = os.path.join(PROJECT_ROOT, "frontend")

cors_value = os.getenv("PHISHING_GUARD_CORS_ORIGINS", "")

if cors_value.strip():
    ALLOWED_ORIGINS = [
        origin.strip()
        for origin in cors_value.split(",")
        if origin.strip()
    ]
else:
    ALLOWED_ORIGINS = [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "chrome-extension://cpdgklbifmogjdlmmlbodokffnffhnfc"
    ]


# --------------------------------------------------
# APPLICATION
# --------------------------------------------------

app = FastAPI(
    title="Phishing Guard API",
    version="0.2.0",
    description="URL-only phishing checking service."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "X-API-Key"]
)

app.mount(
    "/static",
    StaticFiles(directory=FRONTEND_DIR),
    name="static"
)

_cache = {}
_hits = defaultdict(deque)

CACHE_DURATION = 300
MODEL_BUNDLE = None


# --------------------------------------------------
# URL VALIDATION
# --------------------------------------------------

def validate_http_url(value):
    value = value.strip()

    if not re.match(r"^https?://", value, re.I):
        value = "http://" + value

    try:
        parts = urlsplit(value)

        if (
            parts.scheme.lower() not in ("http", "https")
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
        ):
            raise ValueError

        parts.port

    except ValueError:
        raise ValueError("Provide a valid HTTP or HTTPS URL.")

    return value


class CheckRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    source: str = Field(default="dashboard", max_length=40)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value):
        return validate_http_url(value)


class ListRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=253)
    list_type: str
    note: str = Field(default="", max_length=300)


class ReportRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    reason: str = Field(min_length=3, max_length=500)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value):
        return validate_http_url(value)


# --------------------------------------------------
# SECURITY AND RATE LIMITING
# --------------------------------------------------

def require_key(key):
    if not key or key != API_KEY:
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid API key."
        )


def rate_limit(request: Request):
    client = request.client.host if request.client else "unknown"
    q = _hits[client]
    current = time.time()

    while q and q[0] < current - 60:
        q.popleft()

    if len(q) >= 90:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Try again shortly."
        )

    q.append(current)


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def get_domain(url):
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def save_verdict(url, verdict, confidence, reasons, source):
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
            source,
            now()
        )
    )


def get_cached(key):
    entry = _cache.get(key)

    if not entry:
        return None

    if time.time() - entry["time"] > CACHE_DURATION:
        _cache.pop(key, None)
        return None

    return entry["result"]


def set_cached(key, result):
    _cache[key] = {
        "time": time.time(),
        "result": result
    }


# --------------------------------------------------
# STARTUP
# --------------------------------------------------

@app.on_event("startup")
def startup():
    global MODEL_BUNDLE

    init_db()
    MODEL_BUNDLE = load_model()


# --------------------------------------------------
# DASHBOARD AND HEALTH
# --------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def dashboard():
    with open(
        os.path.join(FRONTEND_DIR, "index.html"),
        "r",
        encoding="utf-8"
    ) as file:
        return file.read()


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "Phishing Guard",
        "model_loaded": MODEL_BUNDLE is not None,
        "model_version": (
            MODEL_BUNDLE.get("version", "unknown")
            if MODEL_BUNDLE else None
        )
    }


# --------------------------------------------------
# URL CHECK
# --------------------------------------------------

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
        (item for item in entries if item["list_type"] == "allow"),
        None
    )

    block = next(
        (item for item in entries if item["list_type"] == "block"),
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

    else:
        cached = get_cached(cache_key)

        if cached:
            verdict = cached["verdict"]
            confidence = cached["confidence"]
            reasons = cached["reasons"]
            override = None

        else:
            pred, confidence, bundle = predict_url(url)

            verdict = "phishing" if pred == 1 else "legitimate"
            reasons = explain_features(url)
            override = None

            set_cached(
                cache_key,
                {
                    "verdict": verdict,
                    "confidence": confidence,
                    "reasons": reasons
                }
            )

    save_verdict(
        url,
        verdict,
        confidence,
        reasons,
        payload.source
    )

    bundle = MODEL_BUNDLE or load_model()

    return {
        "url": url,
        "domain": domain,
        "verdict": verdict,
        "confidence": round(confidence, 4),
        "reasons": reasons,
        "override": override,
        "model_version": bundle.get("version", "unknown")
    }


# --------------------------------------------------
# HISTORY
# --------------------------------------------------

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

    for item in result:
        item["reasons"] = json.loads(item["reasons"])

    return result


# --------------------------------------------------
# STATISTICS
# --------------------------------------------------

@app.get("/api/stats")
def stats(x_api_key: str = Header(default="")):
    require_key(x_api_key)

    total = rows(
        "SELECT COUNT(*) AS n FROM verdicts"
    )[0]["n"]

    phish = rows(
        "SELECT COUNT(*) AS n FROM verdicts WHERE verdict='phishing'"
    )[0]["n"]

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

    bundle = MODEL_BUNDLE or load_model()

    return {
        "total": total,
        "phishing": phish,
        "legitimate": total - phish,
        "top_flagged": top,
        "model_metrics": bundle.get("metrics", {}),
        "model_version": bundle.get("version", "unknown")
    }


# --------------------------------------------------
# ALLOWLIST AND BLOCKLIST
# --------------------------------------------------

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

    domain = item.domain.strip().lower().rstrip(".")

    if (
        item.list_type not in ("allow", "block")
        or "/" in domain
        or " " in domain
        or "@" in domain
        or not re.fullmatch(r"[a-z0-9.-]+", domain)
        or ".." in domain
        or domain.startswith(".")
        or domain.endswith(".")
    ):
        raise HTTPException(
            status_code=400,
            detail="Provide a valid domain and list_type 'allow' or 'block'."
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
        (domain, item.list_type, item.note, now())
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


# --------------------------------------------------
# FALSE-POSITIVE REPORTS
# --------------------------------------------------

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
        (item.url, item.reason, now())
    )

    return {"status": "received"}


@app.get("/api/reports")
def reports(x_api_key: str = Header(default="")):
    require_key(x_api_key)

    return rows(
        "SELECT * FROM reports ORDER BY id DESC LIMIT 100"
    )
