# Phishing Guard

Phishing Guard is a project that checks whether a URL looks safe or suspicious.

It helps users identify potentially dangerous links before opening them.

I built this project using Python, FastAPI, Machine Learning, SQLite, and a Chrome extension.

## What does this project do?

- Checks a URL and predicts whether it is phishing or legitimate.
- Shows the reason behind the prediction.
- Keeps a history of checked URLs.
- Allows admins to add URLs to allowlists and blocklists.
- Provides a dashboard to view results and statistics.
- Shows a warning page when a suspicious link is detected.
- Allows users to report a URL if they think the prediction is wrong.

**Note:** The application checks URL text only. It does not open or download the webpage.

## Technologies Used

- Python and FastAPI
- Scikit-learn
- SQLite
- HTML, CSS and JavaScript
- Chrome Extension (Manifest V3)
- Docker and Docker Compose
- Pytest

## 1. How to Run the Project

### Requirements

Install these before starting:

- Python 3.11 or above
- Docker Desktop
- Google Chrome

### Run using Docker (Recommended)

1. Open the project folder in VS Code.
2. Open the terminal.
3. Create a `.env` file in the main project folder.
4. Add your API key in that file:

```env
PHISHING_GUARD_API_KEY=your_secret_key
```

Use your own secret key. Do not share the `.env` file.

5. Run this command:

```bash
docker compose up --build -d
```

6. Wait until the container starts.

Now open these links:

- Dashboard: http://localhost:8000/
- API Documentation: http://localhost:8000/docs
- Health Check: http://localhost:8000/api/health

The dashboard will ask for the API key. Enter the same key you added in the `.env` file.

## 2. How to Install the Chrome Extension

1. Open Google Chrome.
2. Visit `chrome://extensions`.
3. Turn on Developer Mode.
4. Click **Load unpacked**.
5. Select the `extension` folder from this project.
6. Open the extension's Options page.
7. Enter the API URL:

```text
http://127.0.0.1:8000
```

8. Enter the same API key used by the backend.
9. Click Save Settings.

Now the extension can check HTTP and HTTPS links.

When a URL is identified as phishing, the extension shows a warning page instead of opening that link.

## 3. Machine Learning Model

I used the PhiUSIIL phishing URL dataset to train the model.

The model checks URL features such as:

- URL length
- Number of dots and hyphens
- Use of HTTPS
- Suspicious words like login, verify and account
- Number of subdomains
- IP address in the URL

I used a Random Forest classifier for prediction.

The model does not visit the submitted URL. It only analyses the URL text.

### Model Results

The model was tested using a separate test dataset.

- Training records: 176,421
- Testing records: 58,949
- Precision: 99.85%
- Recall: 99.09%
- F1 Score: 99.47%

These results are from the dataset test split. They do not guarantee the same accuracy on every real-world URL.

## 4. API Endpoints

Some important API endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Check API status |
| POST | `/api/check` | Check a URL |
| GET | `/api/verdicts` | View URL history |
| GET | `/api/stats` | View statistics |
| GET | `/api/lists` | View allowlist and blocklist |
| POST | `/api/lists` | Add a URL to a list |
| POST | `/api/reports` | Submit a false-positive report |
| GET | `/api/reports` | View submitted reports |

Protected endpoints require the `X-API-Key` header.

You can test the APIs using the Swagger page:

http://localhost:8000/docs

## 5. Run Tests

Open a terminal inside the `backend` folder and run:

```bash
pytest -q
```

The tests check the URL feature extraction and API functionality.

## 6. Important Notes

- This project is a prototype built for phishing URL detection.
- A URL prediction is not a guarantee that a website is safe or dangerous.
- False positives and false negatives are possible.
- The application does not open or fetch submitted URLs.
- The dashboard and API are designed for local testing.
- Do not use the development setup directly on a public server without proper security changes.

## Project Repository

GitHub: https://github.com/Abinaya26-G/Phishing-Guard