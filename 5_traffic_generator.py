import socket
import numpy as np
import time
import json
import random

# CONFIGURATION
HOST = '127.0.0.1'  # Localhost
PORT = 9999         # The port we will send data to
DELAY = 0.5         # Send a packet every 0.5 seconds

print("[*] Loading Traffic Data...")
X_test = np.load('X_test.npy', allow_pickle=True)
y_test = np.load('y_test.npy', allow_pickle=True)

print(f"[*] Connecting to IDS Server at {HOST}:{PORT}...")

while True:
    try:
        # Create a socket connection
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((HOST, PORT))
            
            # Pick a random packet from our dataset to replay
            idx = random.randint(0, len(X_test) - 1)
            packet_data = X_test[idx].tolist() # Convert numpy to list for JSON
            actual_label = int(y_test[idx])    # Keep track of what it really is
            
            # Bundle data into a message
            payload = {
                "features": packet_data,
                "label_code": actual_label
            }
            
            # Send the data
            s.sendall(json.dumps(payload).encode('utf-8'))
            print(f"[>] Sent Packet ID: {idx}")
            
            # Wait before sending the next one
            time.sleep(DELAY)
            
    except ConnectionRefusedError:
        print("[!] IDS Server is offline. Retrying in 2 seconds...")
        time.sleep(2)
    except KeyboardInterrupt:
        print("\n[!] Stopping Generator.")
        break