
from pathlib import Path
from app.model import train_model

if __name__ == "__main__":
    csv_path = (
        Path(__file__).resolve().parent
        / "data"
        / "PhiUSIIL_Phishing_URL_Dataset.csv"
    )

    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset not found: {csv_path}")

    metrics = train_model(csv_path)

    print("\nREAL DATASET MODEL TRAINED")
    print(metrics)
