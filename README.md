# LogSentinel-AI 🛡️🤖

An intelligent, unsupervised machine learning pipeline designed to parse unstructured Linux system logs, extract deep behavioral features, and identify real-time infrastructure threats and zero-day anomalies.

## 🚀 Overview

Enterprise infrastructure scale generates millions of system event logs daily. Traditional rule-based security mechanisms (SIEMs) fail to detect complex, slow-brute-force attacks, multi-vector intrusions, or malicious internal behaviors. 

`LogSentinel-AI` addresses this bottleneck by transforming raw, unstructured Linux authentication data (`/var/log/auth.log`) into clean numerical feature vectors. By training an unsupervised **Isolation Forest** machine learning model on baseline operational telemetry, the engine detects anomalies based on statistical deviation—isolating hidden threat profiles without requiring pre-labeled attack datasets.

## ✨ Features

- **High-Performance Log Parsing:** Ingests and structures raw `auth.log` data using regex.
- **Behavioral Feature Engineering:** Groups traffic by IP to calculate attempts, failures, failure ratios, and targeted users over a rolling window.
- **Unsupervised ML Detection:** Leverages Scikit-Learn's `IsolationForest` to assign normalized threat severity scores (0.0 to 1.0) to anomalous IPs.
- **Batch Processing Mode:** Trains a baseline model on historical data.
- **Real-Time Live Monitoring:** Streams live `auth.log` files, maintains an in-memory 5-minute rolling window, and alerts on threats within milliseconds of them occurring.
- **Mock Data Simulator:** Includes a built-in traffic simulator to demonstrate the system's ability to catch injected brute-force and invalid user spray attacks.

## 📦 Installation

Ensure you have Python installed, then install the dependencies:

```bash
pip install -r requirements.txt
```

*Requires: `pandas`, `numpy`, `scikit-learn`, `joblib`*

## 🛠️ Usage

### 1. Train the Baseline Model (Batch Mode)
Run the main orchestrator to generate a baseline mock dataset, train the Isolation Forest model, and save the serialized weights to disk for live inference.

```bash
python main.py
```

*This will save the trained model to `models/iso_forest.pkl` and `models/scaler.pkl`.*

### 2. Start Live Monitoring
Launch the real-time AI daemon. It loads your trained baseline model and tails the target log file, waiting for new events to arrive.

```bash
python src/live.py
```

*Note: By default, it tails the mock `data/sample_auth.log`. To monitor a real server, update the `log_file` parameter in `src/live.py` to point to `/var/log/auth.log` (requires sudo).*

### 3. Inject Simulated Attacks
To see the system catch a threat in real-time, open a new terminal window and run the traffic simulator while the live monitor is running:

```bash
python simulate_live_traffic.py
```

The simulator will randomly inject SSH brute-force spikes and invalid user spray attacks. Keep an eye on the `live.py` terminal to watch the AI catch the behavioral deviation and sound the alarm!

## 🏗️ Architecture

```text
[ Raw Linux auth.log ] 
          │
          ▼
[ Regex Parser (ingest.py) ]    ──► Extracts: Timestamp, Process, Target User, Source IP, Flags
          │
          ▼
[ Feature Engine (features.py)] ──► Aggregates by IP: calculates multi-IP concurrency, failure ratios
          │
          ▼
[ Isolation Forest (model.py) ] ──► Flags statistical outliers & assigns Normalized Severity
          │
          ▼
[ Real-Time Engine (live.py) ]  ──► Rolling window stream processor + Console Alert Dispatcher
```
