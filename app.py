from flask import Flask, render_template, Response
import ids_module
import threading
import time
import json
import hashlib
import platform
import os

app = Flask(__name__)

# Enable Debug Mode to see errors in browser
app.config['DEBUG'] = True

# Start NIDS Engine
nids_thread = threading.Thread(target=ids_module.start_nids_engine, daemon=True)
nids_thread.start()

def get_file_hash(filepath):
    """Calculates SHA256 hash. Returns fast placeholder for large files."""
    if not os.path.exists(filepath): return "N/A (File Missing)"
    
    # Optimization: If file is > 100MB, skip hashing to prevent browser timeout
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

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/report')
def report():
    try:
        # Get copy of history
        incidents = list(ids_module.alert_history)
        incidents.reverse()
        
        # --- FORENSIC METADATA ---
        # 1. Evidence Integrity
        log_hash = get_file_hash("conn.log")
        
        # Check if models are in root or 'models/' folder
        model_path = "rf_model.pkl"
        if os.path.exists("models/rf_model.pkl"):
            model_path = "models/rf_model.pkl"
        model_hash = get_file_hash(model_path)
        
        # 2. System Context
        system_info = {
            "node": platform.node(),
            "os": platform.platform(),
        }

        # 3. Incident Stats
        stats = {
            "total": len(incidents),
            "ddos": sum(1 for i in incidents if "DDoS" in i['type']),
            "portscan": sum(1 for i in incidents if "PortScan" in i['type']),
            "bruteforce": sum(1 for i in incidents if "BruteForce" in i['type']),
        }
        
        # 4. Generate Unique Case ID
        case_id = f"CASE-{int(time.time())}"
        generated_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

        # 5. Executive Summary Text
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
                "system": system_info
            }
        )
    except Exception as e:
        # This will print the exact error to your terminal if it crashes
        print(f"REPORT ERROR: {e}")
        return f"INTERNAL SERVER ERROR: {e}", 500

@app.route('/stream')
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