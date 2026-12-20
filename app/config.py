from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = BASE_DIR / "models"
LOGS_DIR = BASE_DIR / "logs"

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 9999
WINDOW_SIZE = 15

PPS_ATTACK_THRESHOLD = 35.0
ALERT_COOLDOWN_SECONDS = 3

NTFY_TOPIC = "Alert"

MODEL_PATH = MODELS_DIR / "rf_model_46.pkl"
SCALER_PATH = MODELS_DIR / "scaler_46.pkl"
ENCODER_PATH = MODELS_DIR / "label_encoder.pkl"
FEATURES_PATH = MODELS_DIR / "features_46.pkl"
LOG_FILE = LOGS_DIR / "threat_logs.csv"

LOG_COLUMNS = [
    "Timestamp",
    "Flow_ID",
    "Source_IP",
    "Status",
    "Threat_Type",
    "Confidence",
    "Packets_Per_Sec",
]
