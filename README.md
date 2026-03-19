# SIEM Dashboard

A full-stack web-based Security Information and Event Management dashboard built with Python and Flask. Aggregates live data from 5 custom-built security tools into one real-time security operations center interface.

---

## 🖥️ Live Dashboard Preview

The dashboard displays real-time data across 6 security panels:

- **Security Score** — composite 0-100 score calculated across all tool categories
- **Port Scan Results** — open ports with risk classification and recommendations
- **Threat Detection Log** — live Windows Event Log threats with severity levels
- **Vulnerability Scan** — gateway vulnerability findings with risk scoring
- **File Integrity Monitor** — real-time file change detection across important folders
- **Password Audit Log** — breach detection results with masked password display
- **Recent Activity Feed** — unified cross-tool event timeline
- **Network Interfaces** — live adapter status and IP mapping

---

## 🛠️ Built With

- Python 3.14
- [Flask](https://flask.palletsprojects.com/) — web framework & REST API
- Vanilla JavaScript — live data fetching every 30 seconds
- HTML/CSS — custom cybersecurity themed UI with no external frameworks

---

## 🔗 Security Tools Integrated

| Tool | Repo | What It Provides |
|------|------|-----------------|
| Network Config Auditor | [network-config-auditor](https://github.com/DanEmmanuel1/network-config-auditor) | Port scan results, firewall status |
| Password Strength Analyzer | [password-strength-analyzer](https://github.com/DanEmmanuel1/password-strength-analyzer) | Breach detection, password scores |
| File Integrity Monitor | [file-integrity-monitor](https://github.com/DanEmmanuel1/file-integrity-monitor) | File change detection |
| Log Analyzer | [log-analyzer](https://github.com/DanEmmanuel1/log-analyzer) | Windows threat events |
| Vulnerability Scanner | [vulnerability-scanner](https://github.com/DanEmmanuel1/vulnerability-scanner) | CVE risk scoring |

---

## 🚀 Getting Started

### Requirements
- Windows 10/11
- Python 3.8+
- All 5 security tools run at least once to generate report files

### Installation

1. Clone the repository:
```
git clone https://github.com/DanEmmanuel1/siem-dashboard.git
cd siem-dashboard
```

2. Create and activate a virtual environment:
```
python -m venv venv
.\venv\Scripts\activate
```

3. Install dependencies:
```
pip install -r requirements.txt
```

4. Update report file paths in `app.py`:
```python
REPORT_PATHS = {
    "password":      r"C:\password-analyzer\password_report.txt",
    "integrity":     r"C:\file-integrity-monitor\integrity_report.txt",
    "threats":       r"C:\log-analyzer\threat_report.txt",
    "vulnerability": r"C:\vulnerability-scanner\vulnerability_report.txt",
}
```

5. Run the dashboard:
```
py app.py
```

6. Open your browser and go to:
```
http://127.0.0.1:5000
```

---

## ⚙️ How It Works

The Flask backend exposes a `/api/data` endpoint that reads and parses all 5 report files in real time. The frontend fetches this endpoint every 30 seconds and updates all panels dynamically without page reload. The security score is calculated by a weighted formula across all tool categories.

---

## 📁 Project Structure
```
siem-dashboard/
├── app.py                  # Flask backend & data parsing engine
├── templates/
│   └── dashboard.html      # Full dashboard UI with live JS
└── requirements.txt        # Project dependencies
```

---

## ⚠️ Disclaimer

This tool is intended for monitoring systems you own or have explicit permission to monitor.

---

## 👤 Author

**DanEmmanuel1**
- GitHub: [@DanEmmanuel1](https://github.com/DanEmmanuel1)
- LinkedIn: [Emmanuel Dan](https://www.linkedin.com/in/emmanuel-dan-458877212)