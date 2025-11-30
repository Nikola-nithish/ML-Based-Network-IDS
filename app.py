from flask import Flask, render_template, Response, jsonify
import ids_module
import threading
import time
import json

app = Flask(__name__)

# Start the NIDS engine in a separate thread so it doesn't block the web server
nids_thread = threading.Thread(target=ids_module.start_nids_engine, daemon=True)
nids_thread.start()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/stream')
def stream():
    """Server-Sent Events (SSE) endpoint to push alerts to the browser."""
    def event_stream():
        while True:
            # Check for new alerts in the queue
            if not ids_module.alert_queue.empty():
                alert = ids_module.alert_queue.get()
                # Format as SSE data
                yield f"data: {json.dumps(alert)}\n\n"
            time.sleep(0.1) # Prevent CPU spinning
    return Response(event_stream(), mimetype="text/event-stream")

if __name__ == '__main__':
    print("🌍 Starting Dashboard on http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, threaded=True)
