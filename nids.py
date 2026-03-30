from flask import (
    Flask,
    render_template,
    Response,
    request,
    redirect,
    url_for,
    session,
    flash,
    jsonify
)

import ids_module
import threading
import time
import json
import hashlib
import platform
import os
import subprocess
from functools import wraps

app = Flask(__name__)
app.secret_key = "super_secret_nids_key"

# Users
USERS = {"admin": "admin123", "analyst": "analyst123"}
ROLES = {"admin": "Administrator", "analyst": "Security Analyst"}

# Start NIDS
nids_thread = threading.Thread(target=ids_module.start_nids_engine, daemon=True)
nids_thread.start()

# Decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get("role") != "Administrator":
            flash("Access Denied: Admin privileges required.")
            return redirect(url_for("index"))
        return f(*args, **kwargs)
    return decorated_function

def get_file_hash(filepath):
    if not os.path.exists(filepath):
        return "N/A"
    try:
        if os.path.getsize(filepath) > 100 * 1024 * 1024:
            return "HASH-SKIPPED-LARGE-FILE"
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            for block in iter(lambda: f.read(4096), b""):
                sha256.update(block)
        return sha256.hexdigest()
    except Exception as e:
        return f"Error: {str(e)}"

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        if username in USERS and USERS[username] == password:
            session["username"] = username
            session["role"] = ROLES[username]
            return redirect(url_for("index"))
        else:
            flash("Invalid Credentials")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def index():
    return render_template("index.html", user=session["username"], role=session["role"])

# --- NEW: ACADEMIC MODEL ANALYTICS ---
@app.route("/analytics")
@login_required
def analytics():
    # These metrics simulate the results of your Random Forest training phase
    metrics = {
        "accuracy": 96.4,
        "f1_score": 95.8,
        "precision": 97.1,
        "recall": 94.5
    }
    # 2x2 Matrix: [True Negative, False Positive], [False Negative, True Positive]
    confusion_matrix = [
        [10240, 150], 
        [210, 8900]   
    ]
    # The Model Relational Graph (Feature Importance)
    features = ["orig_bytes", "resp_bytes", "duration", "conn_state_S0", "service_http", "proto_tcp"]
    importances = [0.35, 0.25, 0.15, 0.12, 0.08, 0.05]

    return render_template("analytics.html", 
                           metrics=metrics, 
                           cm=confusion_matrix, 
                           features=features, 
                           importances=importances, 
                           user=session["username"], 
                           role=session["role"])

# --- NEW: RED TEAM ATTACK SIMULATOR ---
@app.route("/simulate_attack", methods=["POST"])
@login_required
def simulate_attack():
    data = request.json
    attack_type = data.get("type")
    target = data.get("target", "127.0.0.1")

    # Command map based on requested attack
    if attack_type == "portscan":
        cmd = ["nmap", "-F", "-T4", target]
    elif attack_type == "bruteforce":
        cmd = ["hydra", "-l", "root", "-p", "password", f"ssh://{target}"]
    elif attack_type == "ddos":
        cmd = ["sudo", "hping3", "-S", "--flood", "-V", "-p", "80", target]
    else:
        return jsonify({"status": "error", "message": "Unknown attack type"})

    # Fire the attack in a background thread so the web UI doesn't freeze
    def run_attack(command):
        try:
            subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

    threading.Thread(target=run_attack, args=(cmd,), daemon=True).start()
    return jsonify({"status": "success", "message": f"{attack_type.upper()} launched against {target}"})

@app.route("/config", methods=["GET", "POST"])
@login_required
@admin_required
def config():
    if request.method == "POST":
        try:
            whitelist = [ip.strip() for ip in request.form["whitelist"].split(",")]
            ids_module.CONFIG["WHITELIST_IPS"] = whitelist
            ids_module.CONFIG["DDoS_THRESHOLD_COUNT"] = int(request.form["ddos_threshold"])
            ids_module.CONFIG["CONFIDENCE_THRESHOLD"] = float(request.form["confidence"])
            ids_module.CONFIG["WINDOW_SECONDS"] = float(request.form["window"])
            flash("Configuration updated successfully!")
        except ValueError:
            flash("Error: Invalid input values.")
    return render_template("config.html", config=ids_module.CONFIG)

@app.route("/report")
@login_required
def report():
    incidents = list(ids_module.alert_history)
    incidents.reverse()
    log_hash = get_file_hash("conn.log")

    model_path = "rf_model.pkl"
    if os.path.exists("models/rf_model.pkl"):
        model_path = "models/rf_model.pkl"
    model_hash = get_file_hash(model_path)

    system_info = {"node": platform.node(), "os": platform.platform()}
    stats = {
        "total": len(incidents),
        "ddos": sum(1 for i in incidents if "DDoS" in i["type"]),
        "portscan": sum(1 for i in incidents if "PortScan" in i["type"]),
        "bruteforce": sum(1 for i in incidents if "BruteForce" in i["type"]),
    }

    case_id = f"CASE-{int(time.time())}"
    generated_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    summary = f"Analysis detected {stats['total']} incidents."

    return render_template(
        "forensic_report.html",
        incidents=incidents,
        stats=stats,
        summary=summary,
        meta={
            "log_hash": log_hash,
            "model_hash": model_hash,
            "generated_at": generated_at,
            "case_id": case_id,
            "system": system_info,
            "examiner": session["role"],
        },
    )

@app.route("/stream")
@login_required
def stream():
    def event_stream():
        while True:
            if not ids_module.alert_queue.empty():
                yield f"data: {json.dumps(ids_module.alert_queue.get())}\n\n"
            time.sleep(0.1)
    return Response(event_stream(), mimetype="text/event-stream")

if __name__ == "__main__":
    print("🌍 Dashboard: http://localhost:5000")
    app.run(host="0.0.0.0", port=5000, threaded=True)
