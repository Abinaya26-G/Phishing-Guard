# Phishing Guard

A local-first phishing URL checking starter product with:
- FastAPI REST API
- URL-only feature extraction and scikit-learn baseline classifier
- SQLite verdict history, allow/block lists and false-positive reports
- Minimal dark admin dashboard
- Chromium Manifest V3 extension
- Docker Compose support

> **Important assessment note:** The included dataset is a small synthetic teaching/demo dataset. It is not a production-trained phishing model and its metrics must not be presented as real-world performance. Before submitting the assessment, replace it with properly sourced, dated public phishing and benign URL datasets, deduplicate them, use a leakage-aware held-out test set, and record genuine metrics. No live phishing pages are fetched or opened.

## Stack
Python 3.11+, FastAPI, scikit-learn, pandas, joblib, SQLite, vanilla HTML/CSS/JS, Chrome Manifest V3, Docker, pytest.

## 1. Run locally (Windows / VS Code)

Open PowerShell in this folder:

```powershell
cd backend
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python train.py
uvicorn app.main:app --reload
```

If PowerShell blocks activation:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Open:
- Dashboard: http://127.0.0.1:8000/
- API docs: http://127.0.0.1:8000/docs
- Health: http://127.0.0.1:8000/api/health

Default local API key: `dev-change-me`. Set `PHISHING_GUARD_API_KEY` to a long random secret before sharing/deployment. The dashboard uses the local dev key for convenience; do not expose this configuration on a public server.

## 2. Install the Chrome extension

1. Start the API.
2. Open Chrome and visit `chrome://extensions`.
3. Enable **Developer mode**.
4. Choose **Load unpacked** and select the `extension` folder.
5. Open the extension's Options page and set the API URL (default `http://127.0.0.1:8000`) and API key (`dev-change-me`).
6. Test only with the harmless demo URLs shown in the dashboard. Do not visit live phishing URLs.

The extension checks clicked HTTP/HTTPS links. If the API returns a phishing verdict, it opens a warning page. If the API is unavailable, it fails open and allows navigation; this behavior is clearly indicated in the extension. For managed company deployment, configure the extension centrally and use HTTPS.

## 3. Data and model

The baseline uses URL-string features only. It does not fetch webpages. Features include URL length, hostname length, dot/hyphen counts, digit ratio, `@`, IP-host indicator, punycode, HTTPS, suspicious token count, subdomain count and entropy.

For your real assessment dataset:
- Phishing sources: PhishTank / OpenPhish (respect each provider's terms and feed limits).
- Benign source: Tranco top-sites list, after validating/normalizing hostnames.
- Store source, retrieval date, label and license/terms in your dataset notes.
- Do not open phishing URLs. Treat them as strings.
- Remove exact duplicates and inspect domain overlap / temporal leakage.
- Keep a held-out test set separate from training.
- Aim for the requested F1 target, but report actual precision, recall, F1 and confusion matrix. Never fabricate metrics.

Expected CSV format for `backend/data/urls.csv`:
```csv
url,label
https://example.org,0
http://login-example.invalid/verify,1
```
Labels: `0` benign, `1` phishing. Replace the demo CSV with your curated dataset and run `python train.py`.

## 4. API

`POST /api/check`
```json
{"url":"https://example.org"}
```
Header: `X-API-Key: dev-change-me`

`GET /api/health` is a local health check.
Other dashboard endpoints require the API key:
- `GET /api/verdicts`
- `GET /api/stats`
- `GET /api/lists`
- `POST /api/lists`
- `POST /api/reports`

## 5. Docker

From the project root:
```bash
docker compose up --build
```
Dashboard/API: http://localhost:8000

Set `PHISHING_GUARD_API_KEY` in your environment before using Docker beyond local testing. SQLite data persists in the `pg_data` volume.

## 6. Tests

```bash
cd backend
pip install -r requirements.txt
pytest -q
```

## Security limitations and next steps
- URL-only classification can be evaded and can produce false positives/negatives.
- This baseline is not a substitute for browser reputation services, endpoint protection or security review.
- The local dashboard is a prototype; add proper admin login, CSRF protection, role-based access and HTTPS before production.
- Rate limiting is process-local; use a reverse proxy/shared limiter for multi-worker deployment.
- Browser extension permissions are intentionally limited to HTTP/HTTPS navigation checks.
- Safe page fetching is not implemented. Do not add page fetching without an isolated sandbox, strict egress controls and timeouts.
- Rotate the development API key before any shared deployment.
