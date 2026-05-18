import numpy as np
import pandas as pd
import pickle
import time
import sys
import random

# ==========================================
# CONFIGURATION
# ==========================================
DELAY_SECONDS = 0.5

# ANSI Colors
class Colors:
    NORMAL = '\033[92m'
    ALERT = '\033[91m'
    WARNING = '\033[93m'
    END = '\033[0m'

# Store latency values
latency_list = []

# ==========================================
# LOAD SYSTEM RESOURCES
# ==========================================
print(f"{Colors.WARNING}[*] Booting up IoT Intrusion Detection System...{Colors.END}")

try:
    # Load model
    with open('rf_model.pkl', 'rb') as f:
        model = pickle.load(f)

    # Load label encoder
    with open('label_encoder.pkl', 'rb') as f:
        le = pickle.load(f)

    # Load test data
    X_test = np.load('X_test.npy', allow_pickle=True)
    y_test = np.load('y_test.npy', allow_pickle=True)

except FileNotFoundError:
    print("ERROR: Missing model files.")
    sys.exit()

print(f"{Colors.NORMAL}[SUCCESS] AI Model Loaded.{Colors.END}")
print(f"{Colors.NORMAL}[SUCCESS] Monitoring Interface: eth0 (Simulated){Colors.END}")

print("-" * 90)
print(f"{'TIMESTAMP':<15} | {'STATUS':<15} | {'PREDICTED TYPE':<20} | {'LATENCY'}")
print("-" * 90)

# ==========================================
# START SIMULATION LOOP
# ==========================================
try:
    indices = random.sample(range(len(X_test)), 50)

    for i in indices:
        packet_features = X_test[i].reshape(1, -1)

        # ---------------------------
        # LATENCY START
        # ---------------------------
        start_time = time.time()

        prediction_code = model.predict(packet_features)[0]
        prediction_name = le.inverse_transform([prediction_code])[0]

        end_time = time.time()

        latency = end_time - start_time
        latency_list.append(latency)

        # ---------------------------
        # DISPLAY RESULT
        # ---------------------------
        timestamp = time.strftime("%H:%M:%S")

        if prediction_name == 'normal':
            status = f"{Colors.NORMAL}ALLOWED{Colors.END}"
            ptype = prediction_name
        else:
            status = f"{Colors.ALERT}BLOCKED{Colors.END}"
            ptype = f"{Colors.ALERT}{prediction_name.upper()}{Colors.END}"

        print(
            f"{timestamp:<15} | "
            f"{status:<24} | "
            f"{ptype:<25} | "
            f"{latency:.6f} sec"
        )

        time.sleep(DELAY_SECONDS)

# ==========================================
# FINAL AVERAGE LATENCY
# ==========================================
except KeyboardInterrupt:
    print(f"\n{Colors.WARNING}[!] IDS Shutting down...{Colors.END}")

finally:
    if latency_list:
        avg_latency = sum(latency_list) / len(latency_list)

        print("\n" + "="*50)
        print(f"Average Detection Latency: {avg_latency:.6f} seconds")
        print("="*50)