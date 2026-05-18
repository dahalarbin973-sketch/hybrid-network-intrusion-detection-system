import numpy as np
import pandas as pd
import pickle
import matplotlib.pyplot as plt

from sklearn.metrics import (
    confusion_matrix,
    ConfusionMatrixDisplay,
    classification_report,
    accuracy_score,
    roc_curve,
    auc
)

from sklearn.preprocessing import label_binarize

# -----------------------------------
# LOAD MODEL FILES
# -----------------------------------
print("Loading model files...")

with open("rf_model.pkl", "rb") as f:
    model = pickle.load(f)

with open("label_encoder.pkl", "rb") as f:
    le = pickle.load(f)

X_test = np.load("X_test.npy", allow_pickle=True)
y_test = np.load("y_test.npy", allow_pickle=True)

print("Files loaded successfully!")

# -----------------------------------
# PREDICTIONS
# -----------------------------------
y_pred = model.predict(X_test)

print("Predictions completed!")

# -----------------------------------
# ACCURACY
# -----------------------------------
acc = accuracy_score(y_test, y_pred)
print(f"\nAccuracy: {acc*100:.2f}%")

# -----------------------------------
# CLASSIFICATION REPORT
# -----------------------------------
print("\nClassification Report:")
print(classification_report(
    y_test,
    y_pred,
    target_names=le.classes_
))

# -----------------------------------
# CONFUSION MATRIX
# -----------------------------------
print("\nGenerating Confusion Matrix...")

cm = confusion_matrix(y_test, y_pred)

disp = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=le.classes_
)

disp.plot(cmap="Blues")
plt.title("Confusion Matrix")
plt.savefig("confusion_matrix.png")
plt.show()

print("Confusion Matrix saved!")

# -----------------------------------
# FEATURE IMPORTANCE
# -----------------------------------
print("\nGenerating Feature Importance Graph...")

try:
    df = pd.read_csv("train_test_network.csv")

    print("Dataset columns:")
    print(df.columns)

    # Remove target columns safely
    possible_target_cols = ["type", "label", "attack_cat"]

    feature_columns = [
        col for col in df.columns
        if col not in possible_target_cols
    ]

    # Match exact number of model features
    feature_columns = feature_columns[:len(model.feature_importances_)]

    importance = model.feature_importances_

    feat_df = pd.DataFrame({
        "Feature": feature_columns,
        "Importance": importance
    })

    feat_df = feat_df.sort_values(
        by="Importance",
        ascending=False
    )

    print("\nTop 10 Important Features:")
    print(feat_df.head(10))

    plt.figure(figsize=(10,6))
    plt.barh(
        feat_df["Feature"][:10],
        feat_df["Importance"][:10]
    )

    plt.title("Top 10 Feature Importance")
    plt.xlabel("Importance Score")
    plt.ylabel("Feature Name")

    plt.tight_layout()

    plt.savefig("feature_importance.png")
    plt.show()

    print("Feature Importance graph saved successfully!")

except Exception as e:
    print("Feature importance error:")
    print(e)
# -----------------------------------
# DATASET DISTRIBUTION
# -----------------------------------
print("\nGenerating Dataset Distribution Graph...")

try:
    df = pd.read_csv("train_test_network.csv")

    if "type" in df.columns:
        df["type"].value_counts().plot(kind="bar")
    elif "label" in df.columns:
        df["label"].value_counts().plot(kind="bar")
    else:
        print("No label column found")

    plt.title("Dataset Class Distribution")
    plt.xlabel("Attack Type")
    plt.ylabel("Count")
    plt.savefig("dataset_distribution.png")
    plt.show()

    print("Dataset Distribution graph saved!")

except Exception as e:
    print("Dataset graph error:")
    print(e)

# -----------------------------------
# MULTICLASS ROC CURVE
# -----------------------------------
print("\nGenerating Multiclass ROC Curve...")

try:
    classes = np.unique(y_test)

    y_test_bin = label_binarize(
        y_test,
        classes=classes
    )

    y_prob = model.predict_proba(X_test)

    n_classes = y_test_bin.shape[1]

    plt.figure(figsize=(10,6))

    for i in range(n_classes):
        fpr, tpr, _ = roc_curve(
            y_test_bin[:, i],
            y_prob[:, i]
        )

        roc_auc = auc(fpr, tpr)

        plt.plot(
            fpr,
            tpr,
            label=f"{le.classes_[i]} (AUC = {roc_auc:.2f})"
        )

    plt.plot([0,1], [0,1], 'k--')

    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("Multiclass ROC Curve (One-vs-Rest)")
    plt.legend(loc="lower right")

    plt.savefig("roc_curve.png")
    plt.show()

    print("ROC Curve saved successfully!")

except Exception as e:
    print("Error generating ROC curve:")
    print(e)