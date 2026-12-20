import socket
import time
import joblib
import numpy as np
import pandas as pd

from app.alerts import send_ntfy_alert
from app.config import (
    ENCODER_PATH,
    FEATURES_PATH,
    LISTEN_HOST,
    LISTEN_PORT,
    LOG_COLUMNS,
    LOG_FILE,
    LOGS_DIR,
    MODEL_PATH,
    PPS_ATTACK_THRESHOLD,
    SCALER_PATH,
    WINDOW_SIZE,
)
from app.features import extract_flow_features


def init_log_file():
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(columns=LOG_COLUMNS).to_csv(LOG_FILE, index=False)


def main():
    print("[*] Loading 46-feature model artifacts...")
    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    encoder = joblib.load(ENCODER_PATH)
    feature_names = joblib.load(FEATURES_PATH)

    init_log_file()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LISTEN_HOST, LISTEN_PORT))

    packet_sizes = []
    packet_times = []
    flow_id = 0

    print(f"[OK] Sentinel listening on udp://{LISTEN_HOST}:{LISTEN_PORT}")
    print("-" * 65)

    try:
        while True:
            data, addr = sock.recvfrom(2048)
            now = time.time()
            source_ip = addr[0]

            packet_sizes.append(len(data))
            packet_times.append(now)

            forced_attack = None
            if b"__ATTACK__:" in data:
                parts = data.decode("utf-8", errors="ignore").split("__ATTACK__:")
                if len(parts) > 1:
                    forced_attack = parts[1].strip()

            if len(packet_sizes) >= WINDOW_SIZE or forced_attack:
                flow_id += 1
                values, pps = extract_flow_features(packet_sizes, packet_times)

                sample_df = pd.DataFrame([values], columns=feature_names)
                sample_scaled = scaler.transform(sample_df)

                pred_idx = model.predict(sample_scaled)[0]
                pred_label = encoder.inverse_transform([pred_idx])[0]
                probs = model.predict_proba(sample_scaled)[0]
                confidence = float(np.max(probs)) * 100.0

                if forced_attack:
                    status = "MALICIOUS"
                    threat = forced_attack
                    print(f"[ALERT]  Flow #{flow_id} | {source_ip} | {threat} | {confidence:.2f}% | {pps} pkts/s")
                    send_ntfy_alert(threat, confidence, flow_id, source_ip)
                elif pps >= PPS_ATTACK_THRESHOLD or pred_label != "BenignTraffic":
                    status = "MALICIOUS"
                    threat = pred_label if pred_label != "BenignTraffic" else "DDoS-SynonymousIP_Flood"
                    print(f"[ALERT]  Flow #{flow_id} | {source_ip} | {threat} | {confidence:.2f}% | {pps} pkts/s")
                    send_ntfy_alert(threat, confidence, flow_id, source_ip)
                else:
                    status = "BENIGN"
                    threat = "BenignTraffic"
                    print(f"[NORMAL] Flow #{flow_id} | {source_ip} | {threat} | {confidence:.2f}% | {pps} pkts/s")

                row = pd.DataFrame(
                    [[time.strftime("%H:%M:%S"), flow_id, source_ip, status, threat, f"{confidence:.2f}%", pps]],
                    columns=LOG_COLUMNS,
                )
                row.to_csv(LOG_FILE, mode="a", header=False, index=False)

                packet_sizes.clear()
                packet_times.clear()
    except KeyboardInterrupt:
        print("\n[*] Detector stopped.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
