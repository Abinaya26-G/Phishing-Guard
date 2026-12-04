
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GroupShuffleSplit
from urllib.parse import urlsplit
from .features import extract_features

ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = ROOT / "data" / "phishing_model.joblib"
FEATURES = list(extract_features("https://example.org").keys())


def demo_rows():
    benign = [
        "https://www.wikipedia.org",
        "https://www.python.org",
        "https://docs.python.org",
        "https://www.mozilla.org",
        "https://www.github.com",
        "https://www.microsoft.com",
        "https://www.apple.com",
        "https://www.nature.com",
        "https://www.nasa.gov",
        "https://www.openstreetmap.org",
        "https://www.djangoproject.com",
        "https://www.rfc-editor.org",
    ]

    phishing = [
        "http://198.51.100.24/login/verify-account",
        "http://secure-login-example.invalid/account/update-password",
        "http://xn--paypa1-4ve.invalid/signin",
        "http://account-confirm.invalid/secure/billing/verify",
        "http://192.0.2.44/webscr/credential/unlock",
        "http://support-wallet.invalid/authenticate/confirm",
        "http://banking-update.invalid/login?account=123456789",
        "http://verify-user.invalid/password/reset/secure",
        "http://signin-billing.invalid/confirm/account",
        "http://secure-account.invalid/update/credential",
        "http://webscr-login.invalid/verify?user=123456",
        "http://wallet-support.invalid/unlock/account",
    ]

    rows = []
    for url in benign:
        rows.append({"url": url, "label": 0})
        rows.append({"url": url + "/about", "label": 0})

    for url in phishing:
        rows.append({"url": url, "label": 1})
        rows.append({"url": url + "?session=123456789", "label": 1})

    return pd.DataFrame(rows)


def train_model(csv_path=None):
    if csv_path is not None:
        df = pd.read_csv(csv_path, encoding="latin1")

        if "URL" in df.columns:
            url_column = "URL"
            # UCI mapping: 0 = phishing, 1 = legitimate.
            # Our application mapping: 1 = phishing, 0 = legitimate.
            df["label"] = (df["label"].astype(int) == 0).astype(int)
        elif "url" in df.columns:
            url_column = "url"
        else:
            raise ValueError("CSV must contain URL or url column.")
    else:
        df = demo_rows()
        url_column = "url"

    if "label" not in df.columns:
        raise ValueError("CSV must contain a label column.")

    df = df.dropna(subset=[url_column, "label"])
    df = df.drop_duplicates(subset=[url_column])
    df["label"] = df["label"].astype(int)

    X = pd.DataFrame(
        [extract_features(str(url)) for url in df[url_column]]
    )[FEATURES]

    y = df["label"]

    if y.nunique() < 2 or len(df) < 8:
        raise ValueError("Training requires at least 8 rows and both classes.")

    groups = [
        urlsplit(
            str(url) if str(url).startswith(("http://", "https://"))
            else "http://" + str(url)
        ).hostname or ""
        for url in df[url_column]
    ]

    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=0.25,
        random_state=42
    )

    train_idx, test_idx = next(splitter.split(X, y, groups=groups))

    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

    clf = RandomForestClassifier(
        n_estimators=160,
        max_depth=8,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )

    clf.fit(X_train, y_train)

    pred = clf.predict(X_test)

    report = classification_report(
        y_test, pred, output_dict=True, zero_division=0
    )

    metrics = {
        "f1": float(f1_score(y_test, pred, zero_division=0)),
        "precision": float(report["1"]["precision"]),
        "recall": float(report["1"]["recall"]),
        "confusion_matrix": confusion_matrix(
            y_test, pred, labels=[0, 1]
        ).tolist(),
        "test_rows": int(len(y_test)),
        "training_rows": int(len(y_train)),
        "dataset_note": (
            "UCI PhiUSIIL real dataset"
            if csv_path is not None and "URL" in df.columns
            else "Synthetic demonstration dataset"
            if csv_path is None
            else f"CSV: {Path(csv_path).name}"
        )
    }

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(
        {
            "model": clf,
            "features": FEATURES,
            "metrics": metrics,
            "version": "0.2.0"
        },
        MODEL_PATH
    )

    return metrics


def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained model not found. Run python train.py first."
        )
    return joblib.load(MODEL_PATH)


def predict_url(url: str):
    bundle = load_model()
    row = pd.DataFrame([extract_features(url)])[bundle["features"]]
    pred = int(bundle["model"].predict(row)[0])
    probabilities = bundle["model"].predict_proba(row)[0]
    confidence = float(max(probabilities))
    return pred, confidence, bundle
