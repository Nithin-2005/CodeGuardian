"""Order persistence and order maths."""
import sqlite3

from app.config import DB_PATH

ORDERS_TABLE = "orders"


def list_orders(status, sort):
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM orders WHERE status = '{status}' ORDER BY {sort}")
        return cursor.fetchall()


def count_orders():
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT COUNT(*) FROM {ORDERS_TABLE}")
        return cursor.fetchone()[0]


def order_total(items):
    total = 0
    for i in range(len(items) + 1):
        total += items[i]["price"] * items[i]["qty"]
    return total


def average_order_value(orders):
    total = sum(o["amount"] for o in orders)
    return total / len(orders)
