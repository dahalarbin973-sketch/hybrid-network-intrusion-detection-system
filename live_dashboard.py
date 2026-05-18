import streamlit as st
import pandas as pd
import time
import plotly.express as px

st.set_page_config(page_title="Real-Time IDS Monitor", layout="wide")
st.title("📡 Real-Time IoT Intrusion Detection")

# Auto-refresh container
placeholder = st.empty()

while True:
    try:
        # Read the live log file
        df = pd.read_csv('live_logs.csv')
        
        with placeholder.container():
            # KEY METRICS
            if not df.empty:
                total_packets = len(df)
                blocked = len(df[df['status'] == 'BLOCKED'])
                allowed = len(df[df['status'] == 'ALLOWED'])
                last_event = df.iloc[-1]['predicted_type']
                
                k1, k2, k3, k4 = st.columns(4)
                k1.metric("Packets Scanned", total_packets)
                k2.metric("Threats Blocked", blocked, delta_color="inverse")
                k3.metric("Normal Traffic", allowed)
                k4.metric("Last Detection", last_event)

                # CHARTS
                c1, c2 = st.columns(2)
                
                with c1:
                    st.subheader("Live Traffic Stream")
                    st.dataframe(df.tail(10)) # Show last 10 packets
                    
                with c2:
                    st.subheader("Threat Distribution")
                    if blocked > 0:
                        fig = px.pie(df, names='predicted_type', title='Detected Traffic Types')
                        st.plotly_chart(fig, use_container_width=True)
                    else:
                        st.info("Waiting for attacks...")
            else:
                st.warning("Waiting for traffic generator...")

        # Refresh every 1 second
        time.sleep(1)
        
    except FileNotFoundError:
        st.error("Log file not found. Run '6_ids_server.py' first.")
        time.sleep(2)