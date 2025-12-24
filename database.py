import sqlite3
import pandas as pd
from datetime import datetime

DB_FILE = "firewall.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    
    # Tables
    c.execute('''CREATE TABLE IF NOT EXISTS rules 
                 (id INTEGER PRIMARY KEY, action TEXT, protocol TEXT, target_ip TEXT, target_port TEXT)''')
                 
    c.execute('''CREATE TABLE IF NOT EXISTS logs 
                 (id INTEGER PRIMARY KEY, timestamp TEXT, src_ip TEXT, dst_ip TEXT, protocol TEXT, port INTEGER, action TEXT)''')
                 
    c.execute('''CREATE TABLE IF NOT EXISTS threat_intel 
                 (id INTEGER PRIMARY KEY, ip TEXT UNIQUE, reputation_score INTEGER, notes TEXT, date_added TEXT)''')
    
    # Seed Default Rules if empty
    c.execute("SELECT count(*) FROM rules")
    if c.fetchone()[0] == 0:
        c.executemany("INSERT INTO rules (action, protocol, target_ip, target_port) VALUES (?, ?, ?, ?)", [
            ("ALLOW", "TCP", "*", "80"),
            ("ALLOW", "TCP", "*", "443"),
            ("ALLOW", "UDP", "*", "53"),
            ("BLOCK", "TCP", "*", "22"),
            ("BLOCK", "ICMP", "*", "*")
        ])
    
    conn.commit()
    conn.close()

def get_db_connection():
    return sqlite3.connect(DB_FILE, check_same_thread=False)

def log_packet(src, dst, proto, port, action):
    try:
        conn = get_db_connection()
        c = conn.cursor()
        t = datetime.now().strftime("%H:%M:%S")
        c.execute("INSERT INTO logs (timestamp, src_ip, dst_ip, protocol, port, action) VALUES (?, ?, ?, ?, ?, ?)",
                  (t, src, dst, proto, port, action))
        conn.commit()
    except Exception as e:
        print(f"Log Error: {e}")
    finally:
        try: conn.close()
        except: pass

def check_threat(ip):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM threat_intel WHERE ip=?", (ip,))
    result = c.fetchone()
    conn.close()
    return result is not None

def add_threat(ip, score, notes):
    try:
        conn = get_db_connection()
        c = conn.cursor()
        t = datetime.now().strftime("%Y-%m-%d")
        c.execute("INSERT OR REPLACE INTO threat_intel (ip, reputation_score, notes, date_added) VALUES (?, ?, ?, ?)",
                  (ip, score, notes, t))
        conn.commit()
        conn.close()
        return True
    except:
        return False
