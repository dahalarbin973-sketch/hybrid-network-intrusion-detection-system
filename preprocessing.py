import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, MinMaxScaler
from sklearn.model_selection import train_test_split
import pickle # Used to save the encoders for the live simulation later

# ==========================================
# CONFIGURATION
# ==========================================
FILENAME = 'train_test_network.csv'

# We now include a wider range of attacks found in ToN-IoT
TARGET_ATTACKS = [
    'normal', 
    'dos',       # Denial of Service (Required)
    'ddos',      # Distributed DoS
    'mitm',      # Man-in-the-Middle (Required)
    'injection', # Data Injection (Required)
    'password',  # Brute force/Password attacks
    'scanning',  # Network scanning/Probing
    'xss'        # Cross-Site Scripting
]

# ==========================================
# STEP 1: LOAD & FILTER
# ==========================================
print("[*] Step 1: Loading Dataset...")
try:
    # low_memory=False prevents warnings on large files
    df = pd.read_csv(FILENAME, low_memory=False)
except FileNotFoundError:
    print(f"ERROR: Could not find {FILENAME}. Make sure it is in this folder.")
    exit()

# Strip whitespace from column names just in case
df.columns = df.columns.str.strip()

# Check 'type' column (some versions use 'label' or 'attack_cat')
# In ToN-IoT Network CSV, the specific attack name is usually in 'type'
if 'type' not in df.columns:
    print("Error: 'type' column not found. Available columns:", df.columns)
    exit()

print(f"    Original Shape: {df.shape}")
print("    Found these attack types in file:")
print(df['type'].value_counts().head(10))

print("\n[*] Filtering for specific target attacks...")
# Filter the dataframe to keep only the rows belonging to our target list
df = df[df['type'].isin(TARGET_ATTACKS)]

print(f"    Filtered Shape: {df.shape}")
print(f"    Attack Distribution:\n{df['type'].value_counts()}")

# ==========================================
# STEP 2: CLEANING
# ==========================================
print("\n[*] Step 2: Cleaning Data...")
# Replace infinite numbers with NaN, then fill NaNs with 0
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.fillna(0, inplace=True)

# Drop columns that are useless for ID (timestamps, IDs) if they exist
drop_cols = ['ts', 'date', 'time', 'src_ip', 'dst_ip'] # IPs can cause overfitting if not careful
for col in drop_cols:
    if col in df.columns:
        df.drop(columns=[col], inplace=True)

# ==========================================
# STEP 3: ENCODING (Text -> Numbers)
# ==========================================
print("[*] Step 3: Encoding Categorical Features...")
le_dict = {} # Dictionary to store our encoders for later use

# Identify categorical columns (strings)
categorical_cols = df.select_dtypes(include=['object']).columns

for col in categorical_cols:
    if col == 'type': continue # Skip the target label for now
    
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col].astype(str))
    le_dict[col] = le # Save encoder to reverse specific columns if needed

# Encode the Target Label ('type')
# We map them to specific integers so we know which is which
# 0: ddos, 1: dos, 2: injection, 3: mitm, 4: normal, etc. (Alphabetical usually)
target_le = LabelEncoder()
y = target_le.fit_transform(df['type'])

# Save the mapping for the report
label_mapping = dict(zip(target_le.classes_, range(len(target_le.classes_))))
print(f"    Target Label Mapping: {label_mapping}")

# Remove the target label from the input features (X)
# We also remove 'label' if it exists (binary 0/1) as we are doing multi-class classification
drop_targets = ['type', 'label'] 
X = df.drop(columns=[c for c in drop_targets if c in df.columns], axis=1)

# ==========================================
# STEP 4: NORMALIZATION & SPLIT
# ==========================================
print("[*] Step 4: Normalizing & Splitting...")
# Scale all features to 0-1 range
scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(X)

# Split: 80% Train, 20% Test
X_questions_train, X_questions_test, y_answers_train, y_answers_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42)

print(f"    Training Data: {X_questions_train.shape}")
print(f"    Testing Data:  {X_questions_test.shape}")

# ==========================================
# STEP 5: SAVE FILES
# ==========================================
print("\n[*] Step 5: Saving Processed Data...")
np.save('X_questions_train.npy', X_questions_train)
np.save('X_questions_test.npy', X_questions_test)
np.save('y_answers_train.npy', y_answers_train)
np.save('y_answers_test.npy', y_answers_test)

# Save the Scaler and Label Encoder for the LIVE SIMULATION later
with open('scaler.pkl', 'wb') as f:
    pickle.dump(scaler, f)
with open('label_encoder.pkl', 'wb') as f:
    pickle.dump(target_le, f)
    
print("[SUCCESS] All files saved. Ready for Model Training!")