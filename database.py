import sqlite3
import os
from datetime import datetime

DB_FILE = "threat_logs.db"

def get_connection():
    # Use ABSOLUTE path based on current file location so it works from anywhere
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), DB_FILE)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            target_vector TEXT NOT NULL,
            analysis_result TEXT NOT NULL,
            confidence REAL NOT NULL,
            action_taken TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

def insert_scan(target_vector, analysis_result, confidence, action_taken):
    conn = get_connection()
    c = conn.cursor()
    
    # Store timestamp as HH:MM:SS format 
    now = datetime.now()
    timestamp = now.strftime("%H:%M:%S")
    
    c.execute('''
        INSERT INTO scans (timestamp, target_vector, analysis_result, confidence, action_taken)
        VALUES (?, ?, ?, ?, ?)
    ''', (timestamp, target_vector, analysis_result, confidence, action_taken))
    
    conn.commit()
    inserted_id = c.lastrowid
    conn.close()
    
    return {
        "id": inserted_id,
        "timestamp": timestamp,
        "target_vector": target_vector,
        "analysis_result": analysis_result,
        "confidence": confidence,
        "action_taken": action_taken
    }

def get_recent_scans(limit=10):
    conn = get_connection()
    c = conn.cursor()
    c.execute('SELECT * FROM scans ORDER BY id DESC LIMIT ?', (limit,))
    rows = c.fetchall()
    conn.close()
    
    scans = []
    for row in rows:
        scans.append({
            "id": row["id"],
            "timestamp": row["timestamp"],
            "target_vector": row["target_vector"],
            "analysis_result": row["analysis_result"],
            "confidence": row["confidence"],
            "action_taken": row["action_taken"]
        })
    return scans
