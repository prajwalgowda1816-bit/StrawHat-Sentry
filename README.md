# StrawHat Sentry: Machine Learning-Based Android Malware Detection Using APK Feature Analysis

**MCA Final-Year Project**  
**Project Name:** StrawHat Sentry  
**Domain:** Cybersecurity → Android Mobile Security → Malware Detection → Machine Learning  

---

## 🛡️ Project Overview

**StrawHat Sentry** is an advanced, automated Android malware detection system that performs **pure static APK analysis** to classify Android application packages (.apk) as either **BENIGN** or **MALWARE**. 

The system relies strictly on static inspection—analyzing AndroidManifest.xml permissions, components, intents, Dalvik bytecode method invocations, and static taint dataleak signatures without executing or installing the APK. The extracted features are aligned with a 675-dimensional feature space and evaluated using a high-performance **Hybrid Ensemble Model (Random Forest + XGBoost + Extra Trees)**.

---

## 📊 Dataset & Model Evaluation Results

- **Dataset:** AndroMD Android Malware Dataset
- **Total Samples:** 3,547 applications
  - **Benign Apps:** 1,798 (50.76%)
  - **Malware Apps:** 1,744 (49.24%)
- **Total Features:** 675 binary static features
  - Permissions: 278
  - Intents / Actions: 29
  - Services / Components: 43
  - API & Method Calls: 239
  - Taint Dataleaks: 123
- **Data Splitting:** Stratified Train (70%), Validation (15%), Test (15%) with fixed `random_state=42`.

### Actual Test Set Performance Metrics (Zero Data Leakage)

| Model | Accuracy | Precision | Recall | F1-Score | Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Random Forest** | 97.74% | 0.9735 | 0.9809 | 0.9772 | Evaluated |
| **XGBoost** | 97.93% | 0.9772 | 0.9809 | 0.9790 | Evaluated |
| **Extra Trees** | 97.74% | 0.9771 | 0.9771 | 0.9771 | Evaluated |
| **Hybrid Ensemble** | **97.93%** | **0.9772** | **0.9809** | **0.9790** | **Selected Best** |

> **Confusion Matrix on Held-Out Test Set (532 Samples):**
> - True Negatives (TN): 265
> - False Positives (FP): 5
> - False Negatives (FN): 5
> - True Positives (TP): 257

---

## 🏗️ System Architecture

```text
Uploaded Android APK (.apk)
           ↓
Static Analysis Pipeline (Androguard + Bytecode Parser)
  ├── Extract Metadata (Package, Version, Size, SDKs)
  ├── Extract Manifest Permissions (Normal, Dangerous, Suspicious)
  ├── Extract Application Components (Activities, Services, Receivers, Providers)
  └── Scan DEX Bytecode (API Calls, Reflection, IPC, Native Exec, Taints)
           ↓
Feature Alignment & Vector Transformation (Exact 675-D Feature Vector)
           ↓
Hybrid Ensemble ML Inference (RF + XGBoost + Extra Trees)
           ↓
Result: BENIGN (🟢) or MALWARE (🔴) with Confidence Score & Feature Attribution
```

---

## 📂 Project Directory Structure

```text
DroidSentry/
├── app.py                      # Main Streamlit Cyber Dashboard
├── requirements.txt            # Python dependencies
├── README.md                   # Project documentation
│
├── data/
│   └── dataset.csv             # Cleaned AndroMD dataset (3,547 rows × 676 cols)
│
├── models/
│   ├── hybrid_model.pkl        # Trained Soft-Voting Hybrid Ensemble
│   ├── rf_model.pkl            # Trained Random Forest Classifier
│   ├── xgb_model.pkl           # Trained XGBoost Classifier
│   ├── et_model.pkl            # Trained Extra Trees Classifier
│   ├── feature_columns.pkl     # Exactly ordered 675 feature column names
│   └── model_metadata.json     # All real metrics, stats & feature rankings
│
├── src/
│   ├── data_preprocessing.py   # Dataset loading, cleaning & stratified splitting
│   ├── feature_selection.py    # Feature importance analysis & ranking
│   ├── apk_feature_extractor.py# Static APK feature extraction with Androguard
│   ├── model_training.py       # Model training, hyperparameter tuning & saving
│   ├── model_evaluation.py     # Evaluation metrics, confusion matrix & charts
│   └── prediction.py           # Inference engine for APKs & feature vectors
│
├── sample_apks/
│   ├── SampleApp.apk           # Pre-analyzed Benign demo APK
│   ├── malware_sample.apk      # Pre-analyzed Malware demo APK
│   ├── test_app.apk            # Pre-analyzed Clean utility APK
│   └── risk_app.apk            # Pre-analyzed Adware/Risk demo APK
│
└── outputs/
    ├── confusion_matrix.png    # High-resolution confusion matrix plot
    ├── model_comparison.png    # Grouped bar chart comparing all 4 models
    ├── feature_importance.png  # Ranked top 15 APK features chart
    └── evaluation_metrics.json # Machine-readable performance metrics
```

---

## 🚀 How to Run the Application

### 1. Prerequisites
Ensure Python 3.10+ is installed on your system.

### 2. Install Required Dependencies
```bash
pip install -r requirements.txt
```

### 3. Launch Both Web Dashboard & Android Server (Recommended)
You can launch both the **Web Dashboard** (`http://localhost:8501`) and the **Mobile App Server** (`http://<YOUR_IP>:8000`) simultaneously with **one command**:

```bash
python run_all.py
```
*Or on Windows, simply double-click **`start.bat`**.*

---

### Alternative: Run Individually
* **Desktop Web Dashboard:**
  ```bash
  streamlit run app.py
  ```
* **Mobile / Android App Server:**
  ```bash
  python mobile_server.py
  ```


## 🔍 Features & Pages

1. **Dashboard:**
   - Real-time cyber metrics (Total APKs, Benign Apps, Malware Apps, Hybrid Model).
   - Drag-and-drop APK uploader with quick test buttons for preloaded APKs.
   - Recent analysis table with timestamps and confidence percentages.
   - Live prediction result card with confidence progress bar.
   - Mini APK feature breakdown, interactive category donut chart, and cross-model comparison bar chart.

2. **Upload APK:**
   - Dedicated upload console with step-by-step static analysis progress tracking.
   - Quick one-click testing of preloaded benign and malware sample packages.

3. **APK Feature Analysis:**
   - Deep inspection of uploaded APKs:
     - APK metadata (package name, version, file size, min/target SDK).
     - Permission breakdown (Total, Dangerous, Suspicious) with risk level pills.
     - Application components (Activities, Services, Receivers, Providers, Intent Filters).
     - API & Code features (Reflection, Dynamic loading, Suspicious APIs).
     - Risk indicators & detailed permissions table.
     - Top important contributing features horizontal bar graph.

4. **Model Performance:**
   - Complete comparison table for Random Forest, XGBoost, Extra Trees, and Hybrid Ensemble.
   - Full confusion matrix heatmap with True Positives, True Negatives, False Positives, False Negatives.
   - Cross-algorithm performance grouped bar chart.

5. **Feature Importance:**
   - Ranked horizontal bar chart of the top 20 most discriminative APK features.
   - Feature category breakdown and security takeaways.

---

## 🔒 Security Guarantee
- Pure static analysis only.
- APKs are never executed, installed, or permitted to run background code.
- File integrity checks and size limits are strictly enforced.
