"""
train_email_model.py
--------------------
Trains a high-accuracy email phishing detector (TF-IDF + Logistic Regression).
Optimized for memory and speed.
"""
import os, joblib
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

BASE_DIR = os.path.dirname(__file__)

def train():
    print("Training Email Model...")
    csv_path = os.path.join(BASE_DIR, 'email_dataset.csv')
    
    if not os.path.exists(csv_path):
        print(f"Error: {csv_path} not found.")
        return

    # Load a representative sample to ensure memory safety and speed
    print("Loading data...")
    df = pd.read_csv(csv_path, encoding='utf-8', on_bad_lines='skip', nrows=100000)
    df.columns = [c.strip() for c in df.columns]
    
    if 'Body' in df.columns and 'Label' in df.columns:
        df = df.dropna(subset=['Body', 'Label'])
        texts = df['Body'].astype(str).tolist()
        labels = df['Label'].astype(int).tolist()
    elif 'text' in df.columns and 'label' in df.columns:
        df = df.dropna(subset=['text', 'label'])
        texts = df['text'].astype(str).tolist()
        labels = [1 if str(l).strip().lower()=='spam' else 0 for l in df['label']]
    else:
        print("Error: Unknown CSV format.")
        return

    print(f"Training on {len(texts)} samples...")
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )

    pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(ngram_range=(1, 2), max_features=30000, sublinear_tf=True)),
        ('clf', LogisticRegression(class_weight='balanced', max_iter=1000))
    ])
    
    pipeline.fit(X_train, y_train)
    acc = pipeline.score(X_test, y_test) * 100
    print(f"Accuracy: {acc:.2f}%")
    
    joblib.dump(pipeline, os.path.join(BASE_DIR, 'email_model.pkl'))
    print("Model saved -> email_model.pkl")

if __name__ == '__main__':
    train()
