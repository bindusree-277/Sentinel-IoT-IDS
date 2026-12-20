import sys
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import ENCODER_PATH, FEATURES_PATH, MODEL_PATH, MODELS_DIR, SCALER_PATH
from app.features import CLASSES_34, FEATURES_46


def main():
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    print("[*] Training 46-feature Random Forest model...")

    rng = np.random.default_rng(42)

    X_benign = rng.normal(loc=15.0, scale=3.0, size=(1200, 46))
    X_benign[:, 0] = rng.uniform(0.8, 1.2, 1200)
    X_benign[:, 4] = rng.uniform(0.5, 2.5, 1200)

    X_attack = rng.normal(loc=85.0, scale=12.0, size=(1200, 46))
    X_attack[:, 0] = rng.uniform(0.001, 0.01, 1200)
    X_attack[:, 4] = rng.uniform(100.0, 450.0, 1200)

    X = np.vstack([X_benign, X_attack])
    y = ["BenignTraffic"] * 1200 + ["DDoS-SynonymousIP_Flood"] * 1200

    encoder = LabelEncoder()
    encoder.fit(CLASSES_34)
    y_encoded = encoder.transform(y)

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = RandomForestClassifier(n_estimators=100, max_depth=14, random_state=42)
    model.fit(X_scaled, y_encoded)

    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)
    joblib.dump(encoder, ENCODER_PATH)
    joblib.dump(FEATURES_46, FEATURES_PATH)

    print(f"[OK] Saved artifacts to {MODELS_DIR}")


if __name__ == "__main__":
    main()
