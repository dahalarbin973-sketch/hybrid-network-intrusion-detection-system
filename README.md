# Hybrid Network Intrusion Detection System (Hybrid IDS)

A real-time **Hybrid Intrusion Detection System** that integrates **signature-based detection**, **machine learning-based anomaly detection**, and **security monitoring dashboards** to detect both known and unknown cyber threats in network environments.

---

## Project Overview

Traditional Intrusion Detection Systems rely heavily on signature matching, making them ineffective against zero-day attacks and evolving threat patterns.

This project addresses that limitation by combining:

- **Signature-Based Detection** using Snort for known attack signatures
- **Machine Learning-Based Detection** using Random Forest for anomaly detection
- **Real-Time Monitoring** using Splunk dashboards
- **Automated Response Mechanisms** for faster incident handling

This hybrid architecture improves detection coverage while reducing false positives.

---

# System Architecture

```bash
Incoming Network Traffic
        ↓
---------------------------------
Layer 1: Signature-Based Detection
---------------------------------
Snort IDS analyzes packets using predefined rules

Detects:
- SQL Injection
- XSS attacks
- Port scanning
- SSH brute force attacks
- Known DDoS signatures

If attack found:
→ Generate alert
→ Send logs to Splunk

If no known signature found:
        ↓

---------------------------------
Layer 2: Machine Learning Detection
---------------------------------
Random Forest model analyzes traffic behavior

Detects:
- Unknown attacks
- Zero-day threats
- Behavioral anomalies
- Suspicious traffic patterns

If anomaly found:
→ Generate alert
→ Trigger response action

        ↓

---------------------------------
Layer 3: Monitoring & Visualization
---------------------------------
Splunk dashboard displays:

- Live alerts
- Threat analytics
- Attack trends
- Incident logs
- Network activity reports
```

---

# Machine Learning Pipeline

The anomaly detection layer uses a **Random Forest Classifier** trained on the **TON-IoT dataset** to classify malicious and benign network traffic.

## Why Random Forest?

Random Forest was selected because:

- Performs well on high-dimensional network traffic data
- Handles both categorical and numerical features
- Reduces overfitting through ensemble learning
- Provides feature importance insights
- Faster training compared to deep learning models

---

## Data Preprocessing

The preprocessing pipeline includes:

- Handling missing values
- Label encoding categorical variables
- Feature scaling using StandardScaler
- Train-test splitting
- Data balancing and cleaning

---

## Model Training

Algorithm Used:

```python
RandomForestClassifier
```

Training Steps:

1. Load TON-IoT dataset
2. Clean dataset
3. Encode attack labels
4. Split training/testing data
5. Train Random Forest model
6. Save trained model
7. Perform evaluation

---

## Model Evaluation Metrics

The model was evaluated using:

- Accuracy Score
- Precision
- Recall
- F1 Score
- Confusion Matrix
- ROC Curve

### Final Accuracy:
**98.71%**

---

## Feature Analysis

The project includes visualizations for:

- Feature importance analysis
- Correlation matrix
- Dataset distribution
- ROC curve
- Confusion matrix

These visualizations help explain model performance and decision-making.

---

# Dataset

Dataset Used: **TON-IoT Dataset**

The dataset contains multiple attack categories such as:

- DDoS
- DoS
- Backdoor attacks
- Injection attacks
- Password attacks
- Scanning attacks
- Ransomware traffic
- Normal traffic

---

# Technologies Used

- Python
- Scikit-learn
- Snort
- Splunk
- Streamlit
- Wireshark
- Kali Linux
- Ubuntu
- Pandas
- NumPy
- Matplotlib

---

# Results

- Accuracy: **98.71%**
- Average Detection Latency: **0.048 sec**
- Total Response Time: **~2 seconds**
- Real-time alert generation
- Automated threat detection

---

# Future Improvements

- Deep learning models (LSTM/CNN)
- Cloud deployment
- SIEM integration
- Advanced threat intelligence integration

---

# Research Documentation

Detailed report available in:

`docs/MINOR PROJECT IDS.pdf`