import pandas as pd
import numpy as np
import os
import urllib.parse
import re
import joblib
import subprocess
import utils

BASE_DIR = os.path.dirname(__file__)

def get_uci_features(url):
    return utils.get_uci_features(url)

# 1. Generate URLs for Training
# We add both legitimate and phishing examples to balance the model
legit_urls = [
    "https://www.google.com", "https://www.facebook.com", "https://www.youtube.com",
    "https://www.microsoft.com", "https://www.amazon.com", "https://www.apple.com",
    "https://www.netflix.com", "https://www.linkedin.com", "https://en.wikipedia.org",
    "https://twitter.com", "https://www.instagram.com", "https://www.reddit.com",
    "https://www.github.com", "https://www.stackoverflow.com", "https://www.adobe.com",
    "https://www.paypal.com", "https://www.chase.com", "https://www.bankofamerica.com",
    "https://www.wellsfargo.com", "https://www.citibank.com", "https://www.dhl.com",
    "https://www.fedex.com", "https://www.ups.com", "https://www.usps.com",
    "https://www.bing.com", "https://www.yahoo.com", "https://www.ebay.com",
    "https://www.dropbox.com", "https://www.samsung.com", "https://www.booking.com",
    "https://www.airbnb.com", "https://www.spotify.com", "https://www.twitch.tv",
    "https://www.pinterest.com", "https://www.tiktok.com", "https://www.snapchat.com",
    "https://www.telegram.org", "https://www.whatsapp.com", "https://www.zoom.us",
    "https://www.slack.com", "https://www.discord.com", "https://www.trello.com",
    "https://www.canva.com", "https://www.notion.so", "https://www.medium.com",
    "https://www.quora.com", "https://www.imdb.com", "https://www.bbc.com",
    "https://www.nytimes.com", "https://www.cnn.com", "https://www.forbes.com"
]

phishing_urls = [
    "http://google-secure-login.tk", "https://paypal-update-account.xyz",
    "http://192.168.1.50/signin", "https://microsoft-verify-support.online",
    "http://bit.ly/bank-of-america-alert", "https://apple-id-suspended.top",
    "http://amazon-prime-gift-card.best", "http://chase-online-banking-confirm.cf",
    "https://netflix-payment-retry.ga", "http://instagram-login-verify.ml",
    "http://secure-wellsfargo-access.pw", "https://binance-security-update.click",
    "http://coinbase-wallet-restore.link", "https://adobe-account-verify.site",
    "http://dhl-tracking-alert.top", "http://secure-banking-alert.com.ru",
    "https://verify-identity-paypal.support", "http://login-microsoft-online.cf",
    "http://account-update-required.xyz", "https://safety-center-google.top"
]

# 2. Generate Fake SMS (Spam/Smishing)
fake_sms = [
    ("spam", "Urgently required: Your account is suspended. Please verify at http://bit.ly/bank-verify-now"),
    ("spam", "Congratulations! You have won a $500 Amazon Gift Card. Claim here: http://amazon-gift.xyz"),
    ("spam", "Final Notice: Your Netflix subscription has expired. Update payment at https://netflix-update.ga"),
    ("spam", "Your Apple ID has been locked for security reasons. Click to unlock: https://apple-secure.ml"),
    ("spam", "DHL Express: Your package is on hold due to missing address. Confirm at http://dhl-package-id.tk"),
    ("spam", "Alert: Unusual login detected on your Chase account. Verify immediately: http://chase-security-check.online"),
    ("spam", "You have been selected for a free iPhone 15 Pro. No strings attached! Visit: http://free-iphone-claim.best"),
    ("spam", "Urgent: Your IRS tax refund is ready. Submit your info at http://irs-tax-refund.top"),
    ("spam", "Suspicious activity detected on your PayPal account. Log in to review: https://paypal-security-alert.xyz"),
    ("spam", "Microsoft Security: Your password was changed. If this wasn't you, go to: http://microsoft-acc-recovery.ga")
]

# 3. Generate Fake Emails (Phishing)
fake_emails = [
    {"Body": "Dear Customer, your bank account has been locked. Click here to unlock it now: http://chase-secure.ml. Please act fast to avoid permanent closure.", "Label": 1},
    {"Body": "URGENT: Suspicious activity detected on your account. Review the transaction history at https://paypal-security-check.xyz. Failure to do so will result in suspension.", "Label": 1},
    {"Body": "You have won a $1,000 Walmart Gift Card! Claim your reward by entering your details here: http://walmart-gift-claim.best. Hurry, limited time offer!", "Label": 1},
    {"Body": "Your Microsoft subscription has been canceled due to a billing error. Update your payment information immediately: http://microsoft-billing-update.ga.", "Label": 1},
    {"Body": "Final Notice: Your tax return has been flagged for audit. View the details and submit documentation at http://irs-tax-audit.top.", "Label": 1}
]

def augment_url():
    path = os.path.join(BASE_DIR, 'combined_url_dataset.csv')
    if not os.path.exists(path): return
    print("Augmenting URL dataset...")
    df = pd.read_csv(path)
    new_rows = []
    
    # Add phishing examples
    for url in phishing_urls:
        feats = get_uci_features(url)
        feats.append(1) # label=phishing
        new_rows.append(feats)
        
    # Add legit examples
    for url in legit_urls:
        feats = get_uci_features(url)
        feats.append(0) # label=legit
        new_rows.append(feats)
    
    df_new = pd.DataFrame(new_rows, columns=df.columns)
    df = pd.concat([df, df_new], ignore_index=True)
    df.to_csv(path, index=False)
    print(f"URL dataset updated. New size: {len(df)}")

def augment_sms():
    path = os.path.join(BASE_DIR, 'sms_dataset.csv')
    if not os.path.exists(path): return
    print("Augmenting SMS dataset...")
    df = pd.read_csv(path)
    new_rows = []
    for label, text in fake_sms:
        new_rows.append({'v1': label, 'v2': text})
    
    df_new = pd.DataFrame(new_rows)
    df = pd.concat([df, df_new], ignore_index=True)
    df.to_csv(path, index=False)
    print(f"SMS dataset updated. New size: {len(df)}")

def augment_email():
    path = os.path.join(BASE_DIR, 'email_dataset.csv')
    if not os.path.exists(path): return
    print("Augmenting Email dataset...")
    # Since it's 1GB, we'll append to it instead of reading the whole thing
    df_new = pd.DataFrame(fake_emails)
    df_new.to_csv(path, mode='a', header=False, index=False)
    print("Email dataset updated.")

if __name__ == "__main__":
    augment_url()
    augment_sms()
    augment_email()
    
    print("\nStarting training processes...")
    # We use subprocess to ensure fresh environment
    subprocess.run(["python", "train_model.py"], cwd=BASE_DIR)
    subprocess.run(["python", "train_sms_model.py"], cwd=BASE_DIR)
    subprocess.run(["python", "train_email_model.py"], cwd=BASE_DIR)
    print("\nAll models trained successfully.")
