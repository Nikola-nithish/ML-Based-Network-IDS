import sys
import json
import pandas as pd
import joblib
import numpy as np
import time
import threading
import queue
from collections import deque
import subprocess
import os

# --- CONFIGURATION ---
MODEL_PATH = 'models/rf_model.pkl'
LABEL_ENC_PATH = 'models/label_encoder.pkl'
COLS_PATH = 'models/model_columns.pkl'
# Add Laptop IP here to prevent self-flagging
WHITELIST_IPS = ["10.106.222.64", "127.0.0.1", "::1"] 
WINDOW_SECONDS = 2.0
DDoS_THRESHOLD_COUNT = 100 # Reverted to 100 as per your previous working state
CONFIDENCE_THRESHOLD = 0.60

# Global Queue for passing alerts to the Web Server
alert_queue = queue.Queue()
alert_history = deque(maxlen=1000)

def calculate_file_hash(filepath):
    """Calculates SHA256 hash of the log file for forensic integrity."""
    import hashlib
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except:
        return "N/A (Live Stream)"

class TrafficWindow:
    def __init__(self, window_duration):
        self.window_duration = window_duration
        self.timestamps = deque()
        self.syn_count = 0
        
    def add_packet(self, timestamp, state):
        # 1. Add new packet
        self.timestamps.append({'t': timestamp, 'state': state})
        if state == 'S0': 
            self.syn_count += 1

        # 2. Prune old packets (This logic is correct and prevents infinite loops)
        while self.timestamps:
            if timestamp - self.timestamps[0]['t'] > self.window_duration:
                removed = self.timestamps.popleft()
                if removed['state'] == 'S0': 
                    self.syn_count -= 1
            else:
                break
    
    def check_ddos(self):
        total_count = len(self.timestamps)
        
        if total_count > DDoS_THRESHOLD_COUNT:
            if self.syn_count / total_count > 0.5:
                return f"DDoS (SYN Flood) - {total_count} pkts/2s"
            return f"DDoS (Volumetric) - {total_count} pkts/2s"
        return None

def load_models():
    try:
        rf = joblib.load(MODEL_PATH)
        le = joblib.load(LABEL_ENC_PATH)
        cols = joblib.load(COLS_PATH)
        return rf, le, cols
    except Exception as e:
        print(f"❌ Error loading models: {e}")
        return None, None, None

def process_flow(df, rf, le, cols):
    try:
        probs = rf.predict_proba(df)[0]
        max_prob = np.max(probs)
        pred_idx = np.argmax(probs)
        label = le.inverse_transform([pred_idx])[0]
        
        # Simple threshold logic (Reverted from dynamic)
        if max_prob < CONFIDENCE_THRESHOLD: 
            return "BENIGN"
        return label
    except:
        return "Unknown"

def start_nids_engine():
    """Main loop running in a background thread."""
    rf, le, cols = load_models()
    if not rf: return

    window = TrafficWindow(WINDOW_SECONDS)
    
    print("🚀 NIDS Engine Started. Monitoring conn.log...")
    try:
        proc = subprocess.Popen(['tail', '-F', 'conn.log'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        
        while True:
            line = proc.stdout.readline()
            if not line: break
            
            try:
                line_str = line.decode('utf-8').strip()
                if not line_str: continue
                
                data = json.loads(line_str)
                src = data.get('id.orig_h')
                dst = data.get('id.resp_h')
                proto = data.get('proto')
                service = data.get('service') or 'unknown'
                
                # Live Log Stream
                log_event = {
                    "type": "LOG",
                    "timestamp": time.strftime("%H:%M:%S"),
                    "src": src,
                    "dst": dst,
                    "proto": proto,
                    "service": service,
                    "info": f"{data.get('orig_bytes', 0)} bytes | {data.get('conn_state')}"
                }
                alert_queue.put(log_event)

                if src in WHITELIST_IPS: continue

                now = time.time()
                
                # 1. Update Window (Standard Order)
                window.add_packet(now, data.get('conn_state'))
                ddos_alert = window.check_ddos()
                
                if ddos_alert:
                    alert = {
                        "timestamp": time.strftime("%H:%M:%S"),
                        "type": "DDoS",
                        "subtype": ddos_alert,
                        "src": src,
                        "dst": dst,
                        "conf": "100%"
                    }
                    alert_queue.put(alert)
                    alert_history.append(alert)
                    # Note: We continue here to prevent double-alerting on floods
                    continue

                # 2. ML Check
                df = pd.DataFrame([data])
                expected_cats = ['proto', 'service', 'conn_state', 'history']
                for col in expected_cats:
                    if col not in df.columns: df[col] = 'unknown'
                    else: df[col] = df[col].fillna('unknown')

                drop_cols = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'local_orig', 'local_resp']
                df = df.drop(columns=[c for c in drop_cols if c in df.columns], errors='ignore')
                df.fillna(0, inplace=True)
                df = pd.get_dummies(df, columns=expected_cats)
                df = df.reindex(columns=cols, fill_value=0)

                label = process_flow(df, rf, le, cols)
                
                if label != "BENIGN":
                    alert = {
                        "timestamp": time.strftime("%H:%M:%S"),
                        "type": label,
                        "subtype": "ML Detection",
                        "src": src,
                        "dst": dst,
                        "conf": "High"
                    }
                    alert_queue.put(alert)
                    alert_history.append(alert)

            except json.JSONDecodeError:
                pass
            except Exception as e:
                pass
                
    except Exception as e:
        print(f"Critical NIDS Error: {e}")