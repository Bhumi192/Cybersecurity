# AI-Based Network Intrusion Detection System

A full-stack network security application that uses machine learning to detect malicious network traffic in real time. Built with Python, Flask, scikit-learn, and scapy.

---

## Features

| Feature | Description |
|---|---|
| **AI Detection** | ExtraTreesClassifier trained on CIC-IDS2017 classifies every network flow as Normal or Attack |
| **Live Monitoring** | Captures live TCP, UDP, and ICMP traffic from your network interface and classifies each flow in real time |
| **Attack Classification** | Identifies DoS, DDoS, PortScan, BruteForce, WebAttack, Infiltration, and Botnet traffic |
| **Threat Explanation** | Explains why traffic was flagged, summarises evidence, describes possible impact, and recommends defensive actions |
| **Security Alerts** | Automatically generates alerts with severity levels (Critical / High / Warning) when attacks are detected |
| **Detection History** | Stores every prediction in SQLite with filtering by label and attack category |
| **Traffic Visualization** | Line charts, donut charts, protocol distribution bars, and category breakdowns |
| **CSV Analysis** | Upload any CIC-IDS2017-style network flow CSV for batch analysis |
| **Model Evaluation** | Displays accuracy, precision, recall, F1-score, confusion matrix, per-category recall, and feature importances |
| **Reports** | Generate and export security summary and per-analysis reports as JSON |

---

## Project Structure

```
AI_Network_Intrusction/
│
├── app.py                        # Flask application — all 23 routes
├── train_model.py                # ML training pipeline
├── validate_model.py             # Offline model evaluation
├── inspect_dataset.py            # Dataset inspection utility
│
├── modules/
│   ├── database.py               # SQLite schema and all CRUD helpers
│   ├── network_monitor.py        # Live packet capture and flow classification
│   ├── explainer.py              # Threat explanation engine
│   └── reports.py                # Security report generators
│
├── models/
│   ├── intrusion_detection_model.joblib   # Trained model bundle
│   ├── evaluation_results.json            # Training and test metrics
│   └── confusion_matrix.csv              # Confusion matrix from test run
│
├── dataset/
│   └── machinelearningcsv/        # CIC-IDS2017 CSV files (not included)
│
├── database/
│   └── intrusion_detection.db    # SQLite database (auto-created)
│
├── static/
│   ├── css/dashboard.css         # Full dashboard stylesheet
│   └── js/
│       ├── dashboard.js          # Shared utilities, sidebar toggle
│       └── live_monitor.js       # Live monitoring polling and modal
│
├── templates/
│   ├── base.html                 # Shared sidebar and topbar layout
│   ├── index.html                # Dashboard overview
│   ├── live_monitoring.html      # Live traffic monitoring
│   ├── ai_detection.html         # CSV upload and analysis
│   ├── analysis_report.html      # Per-analysis report
│   ├── threat_alerts.html        # Alert management
│   ├── traffic_analysis.html     # Traffic statistics and charts
│   ├── detection_history.html    # Detection log with filters
│   ├── reports.html              # Report generation
│   ├── report_view.html          # Report viewer
│   ├── model_evaluation.html     # Model performance metrics
│   └── error.html                # Error pages
│
└── tests/
    ├── test_app.py               # Flask integration tests
    └── test_train_model.py       # ML pipeline unit tests
```

---

## Requirements

### Python packages

```
flask
joblib
pandas
numpy
scikit-learn
scapy
```

Install all dependencies:

```bash
pip install flask joblib pandas numpy scikit-learn scapy
```

### Windows — Npcap (required for live capture only)

Download and install from **https://npcap.com/#download**

During install, check **"Install Npcap in WinPcap API-compatible mode"**.

> Live monitoring requires Npcap. All other features (CSV analysis, alerts, history, reports, model evaluation) work without it.

---

## Setup

### 1. Create a virtual environment

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
source .venv/bin/activate     # macOS / Linux
```

### 2. Install dependencies

```bash
pip install flask joblib pandas numpy scikit-learn scapy
```

### 3. Download the CIC-IDS2017 dataset

Download from the Canadian Institute for Cybersecurity:
**https://www.unb.ca/cic/datasets/ids-2017.html**

Place the CSV files inside `dataset/machinelearningcsv/`.

Required files:

| File | Role |
|---|---|
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | Training |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | Training |
| `Monday-WorkingHours.pcap_ISCX.csv` | Training |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | Training |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | Training |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | Threshold validation |
| `Wednesday-workingHours.pcap_ISCX.csv` | Held-out test |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | Held-out test |

### 4. Train the model

```bash
python train_model.py
```

This saves `models/intrusion_detection_model.joblib` and `models/evaluation_results.json`.

Optional flags:

```bash
python train_model.py --samples-per-class 5000   # more training data per class
python train_model.py --dataset-folder C:\data   # custom dataset location
```

### 5. Run the application

```bash
# Standard (all features except live capture)
.venv\Scripts\python.exe app.py

# With live capture (requires Npcap, run as Administrator)
# Right-click Command Prompt → "Run as administrator", then:
.venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## Dashboard Pages

| URL | Page | Description |
|---|---|---|
| `/` | Dashboard | KPI cards, traffic charts, attack breakdown, recent alerts |
| `/live-monitoring` | Live Monitor | Start/stop packet capture, real-time flow table, threat explanations |
| `/ai-detection` | AI Detection | Upload CSV for batch analysis |
| `/analysis/<id>` | Analysis Report | Per-file metrics, confusion matrix, category breakdown |
| `/alerts` | Threat Alerts | Alert feed with acknowledge and resolve actions |
| `/traffic-analysis` | Traffic Analysis | Protocol distribution, category charts, history |
| `/detection-history` | Detection History | Filterable log of all predictions |
| `/reports` | Reports | Generate and download security reports |
| `/model-evaluation` | Model Evaluation | Full ML performance metrics |
| `/api/health` | Health API | JSON system status |

---

## Machine Learning

### Model

- **Algorithm:** ExtraTreesClassifier (selected over RandomForestClassifier by validation Attack F1)
- **Pipeline:** `SimpleImputer(strategy="median")` → `ExtraTreesClassifier`
- **Classification:** Binary — Normal vs Attack
- **Features:** 77 numeric CIC-IDS2017 flow features (packet lengths, IATs, TCP flags, byte rates, window sizes)
- **Attack threshold:** ~1.7% (tuned on validation file to maximise Attack F1)

### Attack categories detected

| Category | Examples |
|---|---|
| DoS | DoS Hulk, GoldenEye, Slowloris, SlowHTTPTest |
| DDoS | LOIT-based DDoS |
| PortScan | Full port scanning |
| BruteForce | FTP-Patator, SSH-Patator |
| WebAttack | SQL Injection, XSS, Brute Force HTTP |
| Infiltration | Internal lateral movement |
| Botnet | C2 communication |

### Held-out test results

| File | Accuracy | Attack Recall | Attack F1 |
|---|---|---|---|
| Wednesday (DoS/DDoS) | 87.9% | 98.9% | 85.6% |
| Thursday (Infiltration) | 63.6% | 55.6% | 0.04% |
| **Combined** | **80.8%** | **98.9%** | **72.6%** |

> Infiltration detection is limited because infiltration traffic was not represented in training data.

---

## Live Monitoring

The live monitor captures raw packets with scapy, assembles them into 5-tuple flows, extracts the same 77 features used in training, and runs the model on each completed flow.

**Flow expiry triggers:**
- TCP FIN or RST flag received
- Flow idle for 30 seconds
- 500 packets accumulated (memory cap)

**Protocol support:** TCP, UDP, ICMP

**Threat explanation** — click **🔍 Explain** on any flow to see:
- Why the ML model flagged it
- Which feature values looked suspicious
- What an attacker could achieve with that traffic pattern
- Recommended defensive actions

---

## Database Schema

| Table | Purpose |
|---|---|
| `analysis_sessions` | One row per CSV analysis run |
| `detections` | One row per predicted flow (CSV analyses) |
| `alerts` | Auto-generated alerts with severity and status |
| `live_captures` | One row per classified live flow |
| `traffic_stats` | Periodic aggregate snapshots |
| `reports` | Generated security reports as JSON |

---

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/api/health` | GET | System status (model, database, monitor) |
| `/api/stats` | GET | Dashboard KPI aggregates |
| `/api/live/flows` | GET | Recent live flows for polling |
| `/api/live/explain/<id>` | GET | Threat explanation for one flow |

---

## Running Tests

```bash
.venv\Scripts\python.exe -m pytest tests/ -v
```

---

## Notes

- The application binds to `127.0.0.1:5000` (localhost only). Do not expose it on a public network without authentication.
- Predictions are model estimates. They are not confirmed security incidents and should be validated by a network security professional.
- The model was trained on the CIC-IDS2017 dataset. Performance on different network environments or attack tools may vary.

---

## Dataset Citation

Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani,
"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization",
4th International Conference on Information Systems Security and Privacy (ICISSP), 2018.
