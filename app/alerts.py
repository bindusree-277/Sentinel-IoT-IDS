import threading
import time
import requests
from app.config import ALERT_COOLDOWN_SECONDS, NTFY_TOPIC

_last_alert_time = 0.0

def send_ntfy_alert(threat_label: str, confidence: float, flow_id: int, source_ip: str):
    global _last_alert_time
    now = time.time()
    if now - _last_alert_time < ALERT_COOLDOWN_SECONDS:
        return
    _last_alert_time = now

    def _worker():
        try:
            headers = {
                "Title": "Sentinel-IoT Alert: Intrusion Detected",
                "Priority": "urgent",
                "Tags": "warning,shield",
            }
            body = (
                f"Attack: {threat_label}\n"
                f"Confidence: {confidence:.2f}%\n"
                f"Flow ID: {flow_id}\n"
                f"Source IP: {source_ip}"
            )
            res = requests.post(
                f"https://ntfy.sh/{NTFY_TOPIC}",
                data=body.encode("utf-8"),
                headers=headers,
                timeout=8,
            )
            print(f"[ntfy] HTTP {res.status_code} -> {NTFY_TOPIC}")
        except requests.RequestException as exc:
            print(f"[ntfy] Alert failed: {exc}")

    threading.Thread(target=_worker, daemon=True).start()
