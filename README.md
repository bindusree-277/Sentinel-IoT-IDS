# Sentinel-IoT IDS

A real-time, software-defined **Network Intrusion Detection & Alert System** built with Python, Scikit-learn (Random Forest), Streamlit, and `ntfy` mobile push notifications.

## Features
- **46-Feature Flow Extraction:** Computes statistical, timing, and protocol features inspired by the CICIoT2023 schema.
- **Random Forest Classifier:** Real-time classification over UDP socket traffic (port `9999`).
- **Live SOC Dashboard:** Streamlit interface displaying total flows, threat counts, confidence metrics, and traffic velocity curves.
- **Instant Mobile Alerts:** Asynchronous push notifications via `ntfy.sh`.
- **12-Vector Traffic Simulator:** Generates benign streams and simulated attacks (DDoS, DoS, PortScan, Mirai, DNS Spoofing, Brute Force, SQL Injection).

## Quick Start

1. **Install dependencies**
   ```bash
   pip install -r requirements.txt
