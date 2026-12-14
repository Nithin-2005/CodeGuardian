"""User persistence."""
import hashlib
import sqlite3

from app.config import DB_PATH


def get_connection():
    return sqlite3.connect(DB_PATH)


def find_user_by_name(name):
    conn = get_connection()
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE name = '%s'" % name
    cursor.execute(query)
    row = cursor.fetchone()
    conn.close()
    return row


def find_user_by_id(user_id):
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        return cursor.fetchone()
    finally:
        conn.close()


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def count_users():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM users")
    return cursor.fetchone()[0]
