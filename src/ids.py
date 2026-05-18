import pyshark
import pickle
import pandas as pd
import numpy as np
import time
from collections import defaultdict

# ----------------------------
# LOAD MODEL
# ----------------------------
model = pickle.load(open("rf_model.pkl", "rb"))
scaler = pickle.load(open("scaler.pkl", "rb"))

INTERFACE = "eth0"
TIMEOUT = 5

print("🚀 HYBRID IDS RUNNING...\n")

flows = {}
connection_counter = defaultdict(list)

# ----------------------------
# FLOW KEY
# ----------------------------
def get_flow_key(pkt):
    try:
        if not hasattr(pkt, 'ip'):
            return None

        proto = pkt.transport_layer

        if proto == "TCP":
            src_port = int(pkt.tcp.srcport)
            dst_port = int(pkt.tcp.dstport)
        elif proto == "UDP":
            src_port = int(pkt.udp.srcport)
            dst_port = int(pkt.udp.dstport)
        else:
            return None

        return (pkt.ip.src, src_port, pkt.ip.dst, dst_port, proto)
    except:
        return None


# ----------------------------
# PAYLOAD DETECTION
# ----------------------------
def detect_payload(packet):

    try:
        # SQL Injection
        if 'HTTP' in packet:
            if hasattr(packet.http, 'file_data'):
                data = str(packet.http.file_data).lower()

                if "union select" in data or "select" in data:
                    print("🚨 SQL INJECTION DETECTED")

                if "<script>" in data:
                    print("🚨 XSS ATTACK DETECTED")

                if ".php" in data:
                    print("🚨 FILE UPLOAD DETECTED")

        # URI attacks
        if hasattr(packet, 'http'):
            if hasattr(packet.http, 'request_uri'):
                uri = packet.http.request_uri.lower()

                if "/etc/passwd" in uri or ".env" in uri:
                    print("🚨 LFI / PATH TRAVERSAL")

        # SSH probe
        if 'SSH' in packet:
            print("🚨 SSH PROBE DETECTED")

        # SMTP enum
        if hasattr(packet, 'smtp'):
            text = str(packet).upper()
            if "VRFY" in text or "EXPN" in text:
                print("🚨 SMTP ENUMERATION")

    except:
        pass


# ----------------------------
# START CAPTURE
# ----------------------------
capture = pyshark.LiveCapture(interface=INTERFACE)

for pkt in capture.sniff_continuously():

    try:
        # ----------------------------
        # PAYLOAD DETECTION FIRST
        # ----------------------------
        detect_payload(pkt)

        # ----------------------------
        # FLOW PROCESSING
        # ----------------------------
        key = get_flow_key(pkt)
        if key is None:
            continue

        now = time.time()
        src_ip = key[0]

        # Rate tracking
        connection_counter[src_ip].append(now)
        connection_counter[src_ip] = [
            t for t in connection_counter[src_ip] if now - t < 5
        ]

        # Initialize flow
        if key not in flows:
            flows[key] = {
                "start": now,
                "last": now,
                "src_bytes": 0,
                "dst_bytes": 0,
                "src_pkts": 0,
                "dst_pkts": 0,
                "conn_state": 0,
                "service": 0,
                "http_method": 0,
                "http_status": 0,
                "dns_query": 0,
                "dns_qtype": 0,
                "dns_rcode": 0
            }

        flow = flows[key]
        flow["last"] = now

        pkt_len = int(pkt.length)

        if pkt.ip.src == key[0]:
            flow["src_bytes"] += pkt_len
            flow["src_pkts"] += 1
        else:
            flow["dst_bytes"] += pkt_len
            flow["dst_pkts"] += 1

        # TCP state
        if hasattr(pkt, 'tcp'):
            flags = pkt.tcp.flags

            if flags == "0x0002":
                flow["conn_state"] = 1
            elif flags == "0x0012":
                flow["conn_state"] = 2
            elif flags == "0x0004":
                flow["conn_state"] = 3

        # HTTP
        if 'HTTP' in pkt:
            flow["service"] = 1
            if hasattr(pkt.http, 'request_method'):
                flow["http_method"] = 1
            if hasattr(pkt.http, 'response_code'):
                flow["http_status"] = int(pkt.http.response_code)

        # DNS
        if 'DNS' in pkt:
            flow["service"] = 2
            if hasattr(pkt.dns, 'qry_name'):
                flow["dns_query"] = 1
            if hasattr(pkt.dns, 'qry_type'):
                flow["dns_qtype"] = int(pkt.dns.qry_type)
            if hasattr(pkt.dns, 'flags_rcode'):
                flow["dns_rcode"] = int(pkt.dns.flags_rcode)

        # ----------------------------
        # FLOW TIMEOUT → ML
        # ----------------------------
        if now - flow["start"] > TIMEOUT:

            duration = flow["last"] - flow["start"]

            data = {col: 0 for col in scaler.feature_names_in_}

            data["src_port"] = key[1]
            data["dst_port"] = key[3]
            data["duration"] = duration
            data["src_bytes"] = flow["src_bytes"]
            data["dst_bytes"] = flow["dst_bytes"]
            data["src_pkts"] = flow["src_pkts"]
            data["dst_pkts"] = flow["dst_pkts"]

            if key[4] == "TCP":
                data["proto"] = 1
            elif key[4] == "UDP":
                data["proto"] = 2

            data["conn_state"] = flow["conn_state"]
            data["service"] = flow["service"]
            data["http_method"] = flow["http_method"]
            data["http_status_code"] = flow["http_status"]
            data["dns_query"] = flow["dns_query"]
            data["dns_qtype"] = flow["dns_qtype"]
            data["dns_rcode"] = flow["dns_rcode"]

            # Rate feature
            data["src_pkts"] = len(connection_counter[src_ip])

            # ML predict
            df = pd.DataFrame([data])
            scaled = scaler.transform(df)
            pred = model.predict(scaled)

            if pred[0] == 0:
                print(f"✅ NORMAL FLOW: {key}")
            else:
                print(f"🚨 ML ATTACK DETECTED: {key}")

            del flows[key]

    except Exception as e:
        print("Error:", e)
        continue
