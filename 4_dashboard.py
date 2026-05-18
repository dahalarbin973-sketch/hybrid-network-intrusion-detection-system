import streamlit as st
import pandas as pd
import numpy as np
import pickle
import seaborn as sns
import matplotlib.pyplot as plt
from sklearn.metrics import confusion_matrix, accuracy_score, classification_report

# ==========================================
# CONFIGURATION & PAGE SETUP
# ==========================================
st.set_page_config(page_title="IoT IDS Dashboard", layout="wide")

st.title("🛡️ AI-Based Intrusion Detection System for IoT")
st.markdown("**Project:** Cyber Physical Systems Security | **Team:** Kali Linux Group")
st.markdown("---")

# ==========================================
# 1. LOAD RESOURCES
# ==========================================
@st.cache_data
def load_data():
    # Load the processed test data
    X_test = np.load('X_test.npy', allow_pickle=True)
    y_test = np.load('y_test.npy', allow_pickle=True)
    return X_test, y_test

@st.cache_resource
def load_model():
    with open('rf_model.pkl', 'rb') as f:
        model = pickle.load(f)
    with open('label_encoder.pkl', 'rb') as f:
        le = pickle.load(f)
    return model, le

try:
    X_test, y_test = load_data()
    model, le = load_model()
    class_names = [str(cls) for cls in le.classes_]
except FileNotFoundError:
    st.error("❌ Critical Files Missing! Please run steps 1 and 2 (Preprocessing & Training) first.")
    st.stop()

# ==========================================
# 2. PERFORM PREDICTIONS (ONCE)
# ==========================================
# We predict on a subset (e.g., first 5000 rows) to keep the dashboard fast on VM
sample_size = 5000
X_subset = X_test[:sample_size]
y_subset = y_test[:sample_size]
y_pred = model.predict(X_subset)

# Calculate Metrics
acc = accuracy_score(y_subset, y_pred)
total_attacks = np.sum(y_pred != le.transform(['normal'])[0])
total_normal = np.sum(y_pred == le.transform(['normal'])[0])

# ==========================================
# 3. DASHBOARD METRICS ROW
# ==========================================
col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric("Model Accuracy", f"{acc * 100:.2f}%")
with col2:
    st.metric("Total Packets Scanned", f"{sample_size}")
with col3:
    st.metric("Normal Traffic", f"{total_normal}", delta_color="normal")
with col4:
    st.metric("Attacks Blocked", f"{total_attacks}", delta_color="inverse")

# ==========================================
# 4. VISUALIZATION ROW
# ==========================================
st.subheader("📊 Traffic Analysis & Performance")

c1, c2 = st.columns(2)

# CHART 1: ATTACK DISTRIBUTION
with c1:
    st.markdown("### Attack Type Distribution")
    # Decode numbers back to names
    pred_names = le.inverse_transform(y_pred)
    df_counts = pd.DataFrame(pred_names, columns=['Attack Type'])
    
    fig1, ax1 = plt.subplots()
    sns.countplot(x='Attack Type', data=df_counts, palette="viridis", ax=ax1)
    plt.xticks(rotation=45)
    st.pyplot(fig1)

# CHART 2: CONFUSION MATRIX
with c2:
    st.markdown("### Confusion Matrix (Detection Accuracy)")
    cm = confusion_matrix(y_subset, y_pred)
    
    fig2, ax2 = plt.subplots()
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                xticklabels=class_names, yticklabels=class_names)
    plt.xlabel('Predicted')
    plt.ylabel('Actual')
    st.pyplot(fig2)

# ==========================================
# 5. DETAILED METRICS TABLE
# ==========================================
st.markdown("---")
st.subheader("📋 Detailed Classification Report")
report = classification_report(y_subset, y_pred, target_names=class_names, output_dict=True)
df_report = pd.DataFrame(report).transpose()
st.dataframe(df_report.style.highlight_max(axis=0))

# ==========================================
# 6. LIVE TRAFFIC INSPECTOR (INTERACTIVE)
# ==========================================
st.markdown("---")
st.subheader("🔍 Traffic Log Inspector")
st.write("Inspect raw packet data and the model's decision.")

if st.button("Run Random Inspection"):
    # Pick a random packet
    idx = np.random.randint(0, len(X_test))
    packet = X_test[idx].reshape(1, -1)
    true_label = le.inverse_transform([y_test[idx]])[0]
    pred_label = le.inverse_transform(model.predict(packet))[0]
    
    col_a, col_b = st.columns(2)
    with col_a:
        st.info(f"**Actual Label:** {true_label}")
    with col_b:
        if pred_label == true_label:
            st.success(f"**IDS Prediction:** {pred_label}")
        else:
            st.error(f"**IDS Prediction:** {pred_label} (MISS!)")
            
    st.json({
        "Packet_ID": idx,
        "Raw_Features_Normalized": packet[0].tolist()[:5]  # Show first 5 features
    })