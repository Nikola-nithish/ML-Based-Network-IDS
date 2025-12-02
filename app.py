from flask import Flask, render_template, Response, request, redirect, url_for, session, flash
import ids_module
import threading
import time
import json
import hashlib
import platform
import os
from functools import wraps

app = Flask(__name__)
app.secret_key = 'super_secret_nids_key'  # Required for session management

# --- USERS CONFIG ---
# Simple hardcoded users for the prototype
USERS = {
    "admin": "admin123",   # Role: Admin (Full Access)
    "analyst": "analyst123" # Role: Analyst (Read Only)
}

ROLES = {
    "admin": "Administrator",
    "analyst": "Security Analyst"
}

# Start NIDS Engine
nids_thread = threading.Thread(target=ids_module.start_nids_engine, daemon=True)
nids_thread.start()

# --- AUTH DECORATOR ---
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# --- UTILS ---
def get_file_hash(filepath):
    if not os.path.exists(filepath): return "N/A (File Missing)"
    try:
        if os.path.getsize(filepath) > 100 * 1024 * 1024:
            return "HASH-SKIPPED-LARGE-FILE (Live Stream)"
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            for block in iter(lambda: f.read(4096), b""):
                sha256.update(block)
        return sha256.hexdigest()
    except Exception as e:
        return f"Error: {str(e)}"

# --- ROUTES ---

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        if username in USERS and USERS[username] == password:
            session['username'] = username
            session['role'] = ROLES[username]
            return redirect(url_for('index'))
        else:
            flash('Invalid Credentials')
            
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def index():
    return render_template('index.html', user=session['username'], role=session['role'])

@app.route('/report')
@login_required
def report():
    incidents = list(ids_module.alert_history)
    incidents.reverse()
    
    log_hash = get_file_hash("conn.log")
    
    model_path = "rf_model.pkl"
    if os.path.exists("models/rf_model.pkl"):
        model_path = "models/rf_model.pkl"
    model_hash = get_file_hash(model_path)
    
    system_info = {
        "node": platform.node(),
        "os": platform.platform(),
    }

    stats = {
        "total": len(incidents),
        "ddos": sum(1 for i in incidents if "DDoS" in i['type']),
        "portscan": sum(1 for i in incidents if "PortScan" in i['type']),
        "bruteforce": sum(1 for i in incidents if "BruteForce" in i['type']),
    }
    
    case_id = f"CASE-{int(time.time())}"
    generated_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

    summary = f"Analysis detected {stats['total']} incidents. "
    if stats['ddos']: summary += f"High-volume DDoS activity ({stats['ddos']}). "
    if stats['portscan']: summary += f"Port scanning detected ({stats['portscan']}). "
    if stats['bruteforce']: summary += f"Brute force attempts detected ({stats['bruteforce']})."

    return render_template(
        'forensic_report.html',
        incidents=incidents,
        stats=stats,
        summary=summary,
        meta={
            "log_hash": log_hash,
            "model_hash": model_hash,
            "generated_at": generated_at,
            "case_id": case_id,
            "system": system_info,
            "examiner": session['role']  # Add the logged-in user's role here
        }
    )

@app.route('/stream')
@login_required
def stream():
    def event_stream():
        while True:
            if not ids_module.alert_queue.empty():
                yield f"data: {json.dumps(ids_module.alert_queue.get())}\n\n"
            time.sleep(0.1)
    return Response(event_stream(), mimetype="text/event-stream")

if __name__ == '__main__':
    print("🌍 Dashboard: http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, threaded=True)