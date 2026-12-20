(
echo # Sentinel-IoT IDS
echo.
echo A real-time, software-defined **Network Intrusion Detection ^& Alert System** built with Python, Scikit-learn (Random Forest^), Streamlit, and `ntfy` mobile push notifications.
echo.
echo ## Quick Start
echo.
echo 1. Install dependencies: `pip install -r requirements.txt`
echo 2. Train the 46-feature model: `python scripts/train_model.py`
echo 3. Run in 3 terminals:
echo    - Detector: `python -m app.detector`
echo    - Dashboard: `streamlit run app/dashboard.py`
echo    - Simulator: `python -m app.simulator`
) > README.md
