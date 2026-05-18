import numpy as np
import pandas as pd
import pickle
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

# ==========================================
# 1. LOAD PROCESSED DATA
# ==========================================
print("[*] Loading processed data...")
X_train = np.load('X_train.npy', allow_pickle=True)
X_test  = np.load('X_test.npy', allow_pickle=True)
y_train = np.load('y_train.npy', allow_pickle=True)
y_test  = np.load('y_test.npy', allow_pickle=True)

# Load the label encoder to get class names (e.g., 'dos', 'mitm', 'normal')
with open('label_encoder.pkl', 'rb') as f:
    le = pickle.load(f)
class_names = [str(cls) for cls in le.classes_]

print(f"    Training Samples: {X_train.shape[0]}")
print(f"    Testing Samples:  {X_test.shape[0]}")

# ==========================================
# 2. DEFINE & TRAIN AI MODEL
# ==========================================
print("\n[*] Initializing Random Forest Classifier...")
# n_estimators=100: 100 trees
# n_jobs=-1: Use all CPU cores (Faster on M1)
model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)

print("[*] Training the model (This might take a minute)...")
model.fit(X_train, y_train)
print("[SUCCESS] Model Trained!")

# ==========================================
# 3. EVALUATION (With False Positives)
# ==========================================
print("\n[*] Evaluating Performance...")
y_pred = model.predict(X_test)

# A. Overall Accuracy
overall_acc = accuracy_score(y_test, y_pred)
print(f"    Overall Model Accuracy: {overall_acc * 100:.2f}%")

# B. Calculate Metrics per Class (including False Positives)
cm = confusion_matrix(y_test, y_pred)
metrics_list = []

# Loop through each class to calculate TP, FP, FN, TN
for i, label_name in enumerate(class_names):
    # True Positives: Diagonal element (Correctly predicted as this class)
    tp = cm[i, i]
    
    # False Positives: Column sum minus the diagonal (Predicted as this class, but wasn't)
    fp = cm[:, i].sum() - tp
    
    # False Negatives: Row sum minus the diagonal (Was this class, but predicted as something else)
    fn = cm[i, :].sum() - tp
    
    # True Negatives: Total sum minus (TP + FP + FN)
    tn = cm.sum() - (tp + fp + fn)
    
    # Calculate Precision, Recall (Detection Rate), and Specificity
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0     # Also called Detection Rate
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    
    metrics_list.append({
        "Attack Type": label_name,
        "Precision": f"{precision:.4f}",
        "Recall (DR)": f"{recall:.4f}",
        "F1-Score": f"{f1:.4f}",
        "False Positives": fp,  # <--- The requested column
        "True Positives": tp
    })

# C. Create a Clean Dataframe for the Report
results_df = pd.DataFrame(metrics_list)
print("\n--- Detailed Performance Report ---")
print(results_df.to_string(index=False))

# D. Print Confusion Matrix for verification
print("\n--- Raw Confusion Matrix ---")
print(cm)

# ==========================================
# 4. SAVE THE TRAINED MODEL
# ==========================================
print("\n[*] Saving the trained model...")
with open('rf_model.pkl', 'wb') as f:
    pickle.dump(model, f)

print("[SUCCESS] Model saved as 'rf_model.pkl'. Ready for Simulation!")