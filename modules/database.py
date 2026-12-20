import json
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

DATABASE = "phishguard.db"


def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            scan_type TEXT NOT NULL,
            scanned_content TEXT NOT NULL,
            result TEXT,
            risk TEXT,
            score REAL,
            reasons TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()


def register_user(username, email, password):
    conn = get_db_connection()

    try:
        hashed_password = generate_password_hash(password)

        conn.execute(
            "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
            (username, email, hashed_password)
        )

        conn.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        conn.close()


def login_user(email, password):
    conn = get_db_connection()

    user = conn.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    ).fetchone()

    conn.close()

    if user and check_password_hash(user["password"], password):
        return user

    return None
def save_scan(user_id, scan_type, scanned_content, result_data):

    conn = get_db_connection()

    reasons = json.dumps(result_data.get("reasons", []))

    score = result_data.get(
        "score",
        result_data.get("confidence", 0)
    )

    cursor = conn.execute("""
        INSERT INTO scans (
            user_id,
            scan_type,
            scanned_content,
            result,
            risk,
            score,
            reasons
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        scan_type,
        scanned_content[:2000],
        result_data.get("result", "Unknown"),
        result_data.get("risk", "Unknown"),
        score,
        reasons
    ))

    scan_id = cursor.lastrowid

    conn.commit()
    conn.close()

    return scan_id
def get_user_scans(user_id):

    conn = get_db_connection()

    scans = conn.execute("""
        SELECT *
        FROM scans
        WHERE user_id = ?
        ORDER BY created_at DESC
    """, (user_id,)).fetchall()

    conn.close()

    return scans
def get_scan_by_id(scan_id, user_id):

    conn = get_db_connection()

    scan = conn.execute("""
        SELECT *
        FROM scans
        WHERE id = ? AND user_id = ?
    """, (scan_id, user_id)).fetchone()

    conn.close()

    if scan:
        scan = dict(scan)
        scan["reasons"] = json.loads(scan["reasons"] or "[]")

    return scan