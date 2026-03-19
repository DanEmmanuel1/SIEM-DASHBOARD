from flask import Flask, render_template, jsonify
import os
import json
import re
from datetime import datetime

app = Flask(__name__)

# ============================================================
# REPORT FILE PATHS — points to your actual tool outputs
REPORT_PATHS = {
    "network":       r"C:\network-auditor",
    "password":      r"C:\password-analyzer\password_report.txt",
    "integrity":     r"C:\file-integrity-monitor\integrity_report.txt",
    "threats":       r"C:\log-analyzer\threat_report.txt",
    "vulnerability": r"C:\vulnerability-scanner\vulnerability_report.txt",
}
# ============================================================

def parse_threat_report():
    threats = []
    path = REPORT_PATHS["threats"]
    if not os.path.exists(path):
        return threats
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        blocks = content.split("=" * 60)
        for block in blocks:
            lines = [l.strip() for l in block.strip().splitlines() if l.strip()]
            for line in lines:
                match = re.match(r'\d+\.\s+\[(\w+)\]\s+(.+)', line)
                if match:
                    level = match.group(1)
                    threat_type = match.group(2)
                    time_line = ""
                    details_line = ""
                    idx = lines.index(line)
                    for l in lines[idx+1:idx+4]:
                        if l.startswith("Time:"):
                            time_line = l.replace("Time:", "").strip()
                        if l.startswith("Details:"):
                            details_line = l.replace("Details:", "").strip()
                    threats.append({
                        "level": level,
                        "type": threat_type,
                        "time": time_line,
                        "details": details_line
                    })
    except Exception as e:
        print(f"Error parsing threats: {e}")
    return threats[:20]

def parse_vulnerability_report():
    vulns = []
    path = REPORT_PATHS["vulnerability"]
    if not os.path.exists(path):
        return vulns
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        blocks = content.split("=" * 60)
        for block in blocks:
            lines = [l.strip() for l in block.strip().splitlines() if l.strip()]
            risk_score = 0
            for line in lines:
                if line.startswith("Risk Score:"):
                    try:
                        risk_score = int(line.split(":")[1].strip().split("/")[0])
                    except:
                        pass
                match = re.match(r'\d+\.\s+\[(\w+)\]\s+Port\s+(\d+)\s+—\s+(.+)', line)
                if match:
                    severity = match.group(1)
                    port = match.group(2)
                    service = match.group(3)
                    desc = ""
                    rec = ""
                    idx = lines.index(line)
                    for l in lines[idx+1:idx+4]:
                        if "Description:" in l:
                            desc = l.replace("Description:", "").strip()
                        if "Recommendation:" in l:
                            rec = l.replace("Recommendation:", "").strip()
                    vulns.append({
                        "port": port,
                        "service": service,
                        "severity": severity,
                        "description": desc,
                        "recommendation": rec,
                        "risk_score": risk_score
                    })
    except Exception as e:
        print(f"Error parsing vulns: {e}")
    return vulns[:10]

def parse_integrity_report():
    changes = {"modified": [], "added": [], "deleted": [], "total": 0}
    path = REPORT_PATHS["integrity"]
    if not os.path.exists(path):
        return changes
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        blocks = content.split("=" * 50)
        last_block = ""
        for block in blocks:
            if block.strip():
                last_block = block
        lines = [l.strip() for l in last_block.strip().splitlines() if l.strip()]
        current_section = None
        for line in lines:
            if line == "MODIFIED FILES:":
                current_section = "modified"
            elif line == "ADDED FILES:":
                current_section = "added"
            elif line == "DELETED FILES:":
                current_section = "deleted"
            elif line.startswith("- ") and current_section:
                changes[current_section].append(line[2:])
        changes["total"] = len(changes["modified"]) + len(changes["added"]) + len(changes["deleted"])
    except Exception as e:
        print(f"Error parsing integrity: {e}")
    return changes

def parse_password_report():
    stats = {"total": 0, "breached": 0, "strong": 0, "entries": []}
    path = REPORT_PATHS["password"]
    if not os.path.exists(path):
        return stats
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        blocks = content.split("=" * 50)
        for block in blocks:
            lines = [l.strip() for l in block.strip().splitlines() if l.strip()]
            entry = {}
            for line in lines:
                if line.startswith("Password:"):
                    entry["password"] = line.replace("Password:", "").strip()
                elif line.startswith("Score:"):
                    try:
                        entry["score"] = int(line.replace("Score:", "").strip().split("/")[0])
                    except:
                        entry["score"] = 0
                elif line.startswith("Breached:"):
                    entry["breached"] = "YES" in line.upper()
            if entry.get("password"):
                stats["entries"].append(entry)
                stats["total"] += 1
                if entry.get("breached"):
                    stats["breached"] += 1
                elif entry.get("score", 0) >= 70:
                    stats["strong"] += 1
    except Exception as e:
        print(f"Error parsing passwords: {e}")
    return stats

def calculate_security_score(threats, vulns, integrity, passwords):
    scores = {}

    # Firewall — always 100 unless we detect otherwise
    scores["firewall"] = 100

    # Ports — based on open risky ports
    risky_ports = [v for v in vulns if v["severity"] in ["CRITICAL", "HIGH"]]
    scores["ports"] = max(0, 100 - (len(risky_ports) * 20))

    # SSH — no SSH config found = good
    scores["ssh"] = 100

    # Vulnerabilities
    vuln_score = 100
    for v in vulns:
        if v["severity"] == "CRITICAL":
            vuln_score -= 25
        elif v["severity"] == "HIGH":
            vuln_score -= 15
        elif v["severity"] == "MEDIUM":
            vuln_score -= 8
    scores["vulns"] = max(0, vuln_score)

    # Passwords
    if passwords["total"] > 0:
        breach_ratio = passwords["breached"] / passwords["total"]
        scores["passwords"] = max(0, int(100 - (breach_ratio * 100)))
    else:
        scores["passwords"] = 100

    # Files
    scores["files"] = max(0, 100 - (integrity["total"] * 5))

    # Overall
    overall = int(sum(scores.values()) / len(scores))
    return overall, scores

@app.route("/")
def dashboard():
    return render_template("dashboard.html")

@app.route("/api/data")
def get_data():
    threats = parse_threat_report()
    vulns = parse_vulnerability_report()
    integrity = parse_integrity_report()
    passwords = parse_password_report()
    overall_score, scores = calculate_security_score(threats, vulns, integrity, passwords)

    # Build activity feed
    activity = []
    for t in threats[:5]:
        activity.append({
            "title": t["type"],
            "detail": t["details"],
            "time": t["time"][-8:] if len(t["time"]) > 8 else t["time"],
            "level": t["level"].lower()
        })
    for v in vulns[:3]:
        if v["severity"] in ["CRITICAL", "HIGH"]:
            activity.append({
                "title": f"Port {v['port']} — {v['service']} Vulnerable",
                "detail": v["description"][:60],
                "time": "Recent",
                "level": v["severity"].lower()
            })
    for f in integrity["modified"][:2]:
        activity.append({
            "title": "File Modified",
            "detail": f[-50:],
            "time": "Recent",
            "level": "medium"
        })

    return jsonify({
        "overall_score": overall_score,
        "scores": scores,
        "threats": threats,
        "vulnerabilities": vulns,
        "integrity": integrity,
        "passwords": passwords,
        "activity": activity[:10],
        "stats": {
            "open_ports": len([v for v in vulns if v["severity"] in ["CRITICAL", "HIGH"]]),
            "threats_found": len(threats),
            "vulnerabilities": len(vulns),
            "files_changed": integrity["total"],
            "passwords_audited": passwords["total"],
            "passwords_breached": passwords["breached"],
        },
        "last_updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })

if __name__ == "__main__":
    print("\n" + "="*50)
    print("  SIEM Dashboard Starting...")
    print("  Open your browser and go to:")
    print("  http://127.0.0.1:5000")
    print("="*50 + "\n")
    app.run(debug=False, host="127.0.0.1", port=5000)