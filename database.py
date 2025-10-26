import sqlite3
from datetime import datetime

DB_NAME = "cybershield.db"

def connect_db():
    return sqlite3.connect(DB_NAME)

def init_db():
    conn = connect_db()
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        mac TEXT NOT NULL UNIQUE,
        hostname TEXT,
        manufacturer TEXT,
        first_seen TEXT,
        last_seen TEXT
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        type TEXT NOT NULL,
        message TEXT NOT NULL,
        date TEXT NOT NULL
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        total_devices INTEGER,
        suspicious INTEGER,
        timestamp TEXT NOT NULL
    )
    """)
    conn.commit()
    conn.close()

def register_device(ip, mac, hostname, manufacturer):
    conn = connect_db()
    cursor = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("SELECT id FROM devices WHERE mac=?", (mac,))
    row = cursor.fetchone()
    if row:
        cursor.execute("UPDATE devices SET ip=?, hostname=?, manufacturer=?, last_seen=? WHERE mac=?", (ip, hostname, manufacturer, now, mac))
        device_id = row[0]
    else:
        cursor.execute("INSERT INTO devices (ip, mac, hostname, manufacturer, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)", (ip, mac, hostname, manufacturer, now, now))
        device_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return device_id

def log_alert(type_, message):
    conn = connect_db()
    cursor = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO alerts (type, message, date) VALUES (?, ?, ?)", (type_, message, now))
    conn.commit()
    conn.close()

def log_scan(total_devices, suspicious=0):
    conn = connect_db()
    cursor = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO scans (total_devices, suspicious, timestamp) VALUES (?, ?, ?)", (total_devices, suspicious, now))
    conn.commit()
    conn.close()

def get_devices():
    conn = connect_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, ip, mac, hostname, manufacturer, first_seen, last_seen FROM devices ORDER BY last_seen DESC")
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_alerts(limit=50):
    conn = connect_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, type, message, date FROM alerts ORDER BY date DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_scans(limit=20):
    conn = connect_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, total_devices, suspicious, timestamp FROM scans ORDER BY timestamp DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

if __name__ == '__main__':
    init_db()
    print('Database initialized: {}'.format(DB_NAME))
