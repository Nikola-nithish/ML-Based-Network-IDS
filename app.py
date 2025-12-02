from flask import Flask, render_template, Response, jsonify
import ids_module
import threading
import time
import json

app = Flask(__name__)

# Start the NIDS engine
nids_thread = threading.Thread(target=ids_module.start_nids_engine, daemon=True)
nids_thread.start()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/report')
def report():
    """Generates a printable HTML report of all incidents."""
    # Get copy of history
    incidents = list(ids_module.alert_history)
    # Sort by time desc
    incidents.reverse()
    
    stats = {
        "total": len(incidents),
        "ddos": sum(1 for i in incidents if "DDoS" in i['type']),
        "portscan": sum(1 for i in incidents if "PortScan" in i['type']),
        "bruteforce": sum(1 for i in incidents if "BruteForce" in i['type']),
    }
    
    return render_template('report.html', incidents=incidents, stats=stats, date=time.strftime("%Y-%m-%d %H:%M:%S"))

@app.route('/stream')
def stream():
    def event_stream():
        while True:
            if not ids_module.alert_queue.empty():
                alert = ids_module.alert_queue.get()
                yield f"data: {json.dumps(alert)}\n\n"
            time.sleep(0.1)
    return Response(event_stream(), mimetype="text/event-stream")

if __name__ == '__main__':
    print("🌍 Starting Dashboard on http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, threaded=True)