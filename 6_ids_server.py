import socket
import pickle
import numpy as np
import json
import csv
import os
from datetime import datetime

# CONFIGURATION
HOST = '0.0.0.0' # Listen on all interfaces
PORT = 9999
LOG_FILE = 'live_logs.csv'

# Initialize Log File with Headers
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['timestamp', 'actual_type', 'predicted_type', 'status'])

# Load AI Model
print("[*] Loading AI Model...")
with open('rf_model.pkl', 'rb') as f:
    model = pickle.load(f)
with open('label_encoder.pkl', 'rb') as f:
    le = pickle.load(f)

print(f"[*] IDS Server Listening on port {PORT}...")

# Start Server
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind((HOST, PORT))
    s.listen()
    
    while True:
        conn, addr = s.accept()
        with conn:
            # Receive data (buffer size 4096 bytes)
            data = conn.recv(4096)
            if not data:
                continue
                
            # 1. Parse Incoming Data
            payload = json.loads(data.decode('utf-8'))
            features = np.array(payload['features']).reshape(1, -1)
            actual_code = payload['label_code']
            
            # 2. AI Prediction
            pred_code = model.predict(features)[0]
            
            # 3. Decode Labels (Numbers -> Names)
            actual_type = le.inverse_transform([actual_code])[0]
            pred_type = le.inverse_transform([pred_code])[0]
            
            # 4. Determine Status
            status = "BLOCKED" if pred_type != 'normal' else "ALLOWED"
            
            # 5. Log to File (For the Dashboard)
            timestamp = datetime.now().strftime("%H:%M:%S")
            log_entry = [timestamp, actual_type, pred_type, status]
            
            with open(LOG_FILE, 'a', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(log_entry)
            
            # Console Output
            color = "\033[91m" if status == "BLOCKED" else "\033[92m"
            reset = "\033[0m"
            print(f"[{timestamp}] Incoming from {addr} | Pred: {color}{pred_type.upper()}{reset}")