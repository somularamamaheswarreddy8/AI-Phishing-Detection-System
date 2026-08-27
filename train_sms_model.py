"""
train_sms_model.py
------------------
Trains a high-accuracy SMS spam/smishing detector (TF-IDF + Logistic Regression).
Includes advanced data augmentation and modern phishing templates.
"""
import os, io, joblib, requests, random
import pandas as pd
import numpy as np
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

BASE_DIR = os.path.dirname(__file__)

# Modern Phishing Templates for Augmentation
PHISHING_TEMPLATES = [
    "Your {bank} account has been restricted due to unusual activity. Verify your identity at {url}",
    "URGENT: A new login was detected on your {service} account from {location}. Secure your account: {url}",
    "Your package from {vendor} is held at our warehouse. Please pay the outstanding delivery fee of {amount} at {url}",
    "The {govt_agency} has issued a tax refund of {amount} to you. Claim your rebate now: {url}",
    "Notification: Your {service} subscription has been suspended. Update your payment method to avoid cancellation: {url}",
    "Your Apple ID was used to sign in to a new device. If this wasn't you, reset your password at {url}",
    "CONGRATULATIONS! You have been selected for a {job_title} position at {company}. Apply here: {url}",
    "Important: Your {bank} debit card has been deactivated. Reactivate it by visiting {url}",
    "Final Notice: You have an unpaid {utility} bill. Pay now to avoid disconnection: {url}",
    "Alert: Someone tried to change your {service} recovery phone number. Click here to reject: {url}"
]

BANKS = ["Wells Fargo", "Chase", "Bank of America", "HSBC", "Barclays", "Scotiabank", "Citibank"]
SERVICES = ["Netflix", "Spotify", "Amazon", "Microsoft", "Google", "PayPal", "Apple", "Facebook"]
LOCATIONS = ["Moscow, RU", "Beijing, CN", "Lagos, NG", "Kiev, UA", "Unknown Device"]
VENDORS = ["Amazon", "FedEx", "UPS", "DHL", "eBay"]
GOVT_AGENCIES = ["IRS", "HMRC", "CRA", "Tax Office"]
JOB_TITLES = ["Remote Assistant", "Data Entry", "Project Manager", "Customer Service"]
COMPANIES = ["Global Tech", "Remote Solutions", "Cloud Inc", "Digital Services"]
UTILITIES = ["Electric", "Water", "Gas", "Broadband"]
AMOUNTS = ["$1.99", "$4.50", "£2.50", "€3.00", "$500.00", "$1,250.00"]
URLS = [
    "http://bit.ly/secure-login-342", "https://verify-account.online", 
    "http://short.url/pay-now", "https://auth-service.xyz",
    "http://claim-reward.top", "https://update-billing.ga"
]

def generate_synthetic_phishing(count=5000):
    """Generates synthetic phishing messages based on templates."""
    synthetic_data = []
    for _ in range(count):
        template = random.choice(PHISHING_TEMPLATES)
        msg = template.format(
            bank=random.choice(BANKS),
            service=random.choice(SERVICES),
            location=random.choice(LOCATIONS),
            vendor=random.choice(VENDORS),
            govt_agency=random.choice(GOVT_AGENCIES),
            job_title=random.choice(JOB_TITLES),
            company=random.choice(COMPANIES),
            utility=random.choice(UTILITIES),
            amount=random.choice(AMOUNTS),
            url=random.choice(URLS)
        )
        synthetic_data.append((msg, 1))
    return synthetic_data

def load_local_csv():
    """Supports 'Body/Label' (int) and 'v1/v2' (UCI str) formats."""
    csv_path = os.path.join(BASE_DIR, 'sms_dataset.csv')
    if not os.path.exists(csv_path):
        return [], []
    df = pd.read_csv(csv_path, encoding='utf-8', on_bad_lines='skip')
    df.columns = [c.strip() for c in df.columns]
    
    if 'v1' in df.columns and 'v2' in df.columns:
        return df['v2'].astype(str).tolist(), [1 if str(l).strip().lower()=='spam' else 0 for l in df['v1']]
    elif 'Body' in df.columns and 'Label' in df.columns:
        return df['Body'].astype(str).tolist(), df['Label'].astype(int).tolist()
    return [], []

def load_public_data():
    """UCI SMS Spam Collection mirror."""
    url = 'https://raw.githubusercontent.com/justmarkham/pycon-2016-tutorial/master/data/sms.tsv'
    try:
        r = requests.get(url, timeout=15)
        df = pd.read_csv(io.StringIO(r.text), sep='\t', header=None, names=['label', 'text'])
        return df['text'].astype(str).tolist(), [1 if l == 'spam' else 0 for l in df['label']]
    except:
        return [], []

from sklearn.ensemble import RandomForestClassifier

# ... (templates and generators remain similar but with more variety)

def train():
    print("Loading data...")
    t1, l1 = load_local_csv()
    t2, l2 = load_public_data()
    
    texts, labels = t1 + t2, l1 + l2
    
    print(f"Original dataset size: {len(texts)}")
    
    # Data Augmentation (even more)
    print("Augmenting dataset with synthetic phishing samples...")
    synthetic = generate_synthetic_phishing(15000) 
    for t, l in synthetic:
        texts.append(t)
        labels.append(l)
    
    print(f"Final dataset size: {len(texts)}")

    if not texts:
        return print("Error: No data.")

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )

    print("Training SMS Model (TF-IDF + Logistic Regression)...")
    pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(
            ngram_range=(1, 3), 
            max_features=25000, 
            sublinear_tf=True,
            stop_words='english'
        )),
        ('clf', LogisticRegression(
            class_weight='balanced', 
            solver='liblinear',
            C=10, 
            max_iter=2000,
            random_state=42
        ))
    ])

    
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    print("\nModel Performance:")
    print(classification_report(y_test, y_pred))
    print(f"Accuracy: {pipeline.score(X_test, y_test)*100:.2f}%")
    
    joblib.dump(pipeline, os.path.join(BASE_DIR, 'sms_model.pkl'))
    print("Model saved -> sms_model.pkl")


if __name__ == '__main__':
    train()

