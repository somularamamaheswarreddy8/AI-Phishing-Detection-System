import pandas as pd
import numpy as np
import os
import urllib.parse
import re
import utils

BASE_DIR = os.path.dirname(__file__)

def get_uci_features(url):
    return utils.get_uci_features(url)

# Manual Phishing Examples
fake_urls = [
    "http://google-secure-login.tk", "https://paypal-update-account.xyz",
    "http://192.168.1.50/signin", "https://microsoft-verify-support.online",
    "http://bit.ly/bank-of-america-alert", "https://apple-id-suspended.top",
    "http://amazon-prime-gift-card.best", "http://chase-online-banking-confirm.cf"
]
fake_sms = [
    ("spam", "Your bank account has been restricted due to unusual activity. Verify your identity at http://secure-bank.tk"),
    ("spam", "URGENT: A new login was detected on your Netflix account from Moscow, RU. Secure your account: http://netflix-secure.xyz"),
    ("spam", "Your package from Amazon is held at our warehouse. Please pay the delivery fee at http://short.url/pay-now"),
    ("spam", "The IRS has issued a tax refund of $1,250.00 to you. Claim your rebate now: http://irs-refund.top"),
    ("spam", "Notification: Your Spotify subscription has been suspended. Update billing: http://spotify-update.ga"),
    ("spam", "Your Apple ID was used to sign in to a new device. Reset password: http://apple-verify.xyz"),
    ("spam", "CONGRATULATIONS! You have been selected for a Remote Assistant position. Apply here: http://bit.ly/job-apply-now"),
    ("spam", "Important: Your Chase debit card has been deactivated. Reactivate it at http://chase-reactivate.online"),
    ("spam", "Final Notice: You have an unpaid Electric bill. Pay now to avoid disconnection: http://pay-utility.xyz"),
    ("spam", "Alert: Someone tried to change your Google recovery phone number. Click here to reject: http://google-safety.tk")
]


# URL Dataset
combo_path = os.path.join(BASE_DIR, 'combined_url_dataset.csv')
if os.path.exists(combo_path):
    print("Augmenting URL dataset...")
    df_url = pd.read_csv(combo_path)
    
    # Random sampling augmentation
    new_url_data = df_url.sample(n=10000, replace=True).copy()
    
    # Manual examples augmentation
    manual_rows = []
    for url in fake_urls:
        feats = get_uci_features(url)
        feats.append(1) # label=1
        manual_rows.append(feats)
    df_manual = pd.DataFrame(manual_rows, columns=df_url.columns)
    
    df_url = pd.concat([df_url, new_url_data, df_manual], ignore_index=True)
    df_url.to_csv(combo_path, index=False)
    print(f"URL dataset augmented. New size: {len(df_url)}")

# SMS Dataset
sms_path = os.path.join(BASE_DIR, 'sms_dataset.csv')
if os.path.exists(sms_path):
    print("Augmenting SMS dataset...")
    df_sms = pd.read_csv(sms_path)
    
    # Random sampling augmentation
    new_sms_data = df_sms.sample(n=10000, replace=True).copy()
    
    # Manual examples augmentation
    df_manual_sms = pd.DataFrame([{'v1': l, 'v2': t} for l, t in fake_sms])
    
    df_sms = pd.concat([df_sms, new_sms_data, df_manual_sms], ignore_index=True)
    df_sms.to_csv(sms_path, index=False)
    print(f"SMS dataset augmented. New size: {len(df_sms)}")

# Email Dataset
email_path = os.path.join(BASE_DIR, 'email_dataset.csv')
if os.path.exists(email_path):
    print("Augmenting Email dataset...")
    # Just random sampling for now due to size
    new_email_data = pd.DataFrame([{"Body": "URGENT: Your account access is restricted. Verify now at http://secure-login.tk", "Label": 1}] * 5)
    new_email_data.to_csv(email_path, mode='a', header=False, index=False)
    print("Email dataset augmented.")

