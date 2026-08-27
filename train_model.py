"""
train_model.py
--------------
Loads the pre-built combined_url_dataset.csv and trains a
Decision Tree Classifier for URL phishing detection.

Dataset: combined_url_dataset.csv (15,349 rows)
  - Merged from UCI dataset_phishing + url_dataset_raw
  - 30 structural URL features + 1 label column
Model: phishing_model.pkl
"""
import os, joblib
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

BASE_DIR = os.path.dirname(__file__)

def train():
    combo_path = os.path.join(BASE_DIR, 'combined_url_dataset.csv')

    if not os.path.exists(combo_path):
        print("Error: combined_url_dataset.csv not found. Please regenerate it.")
        return

    print("=" * 55)
    print("Loading combined_url_dataset.csv ...")
    df = pd.read_csv(combo_path)

    X = df.drop('label', axis=1)
    y = df['label']

    total   = len(df)
    phish   = int(y.sum())
    legit   = int((y == 0).sum())
    print(f"  Total Rows : {total}")
    print(f"  Phishing   : {phish}")
    print(f"  Legit      : {legit}")
    print("=" * 55)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("\nTraining RandomForest Classifier ...")
    from sklearn.ensemble import RandomForestClassifier
    clf = RandomForestClassifier(
        n_estimators=200, 
        max_depth=25,
        random_state=42, 
        class_weight='balanced'
    )
    clf.fit(X_train, y_train)

    acc = clf.score(X_test, y_test) * 100
    print(f"  Validation Accuracy : {acc:.2f}%")
    
    y_pred = clf.predict(X_test)
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legit', 'Phishing']))

    out_path = os.path.join(BASE_DIR, 'phishing_model.pkl')
    joblib.dump(clf, out_path)
    print(f"  Model saved : phishing_model.pkl")
    print("=" * 55)

if __name__ == '__main__':
    train()
