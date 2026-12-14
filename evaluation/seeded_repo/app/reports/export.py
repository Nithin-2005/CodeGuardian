"""CSV exports for the back office."""
import csv
import io
import json
from os.path import *

EXPORT_COUNT = 0


def export_orders_csv(rows):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "name", "amount"])
    for row in rows:
        writer.writerow([row["id"], row["name"], row["amount"]])
    return buffer.getvalue()


def export_customers_csv(rows):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "name", "amount"])
    for row in rows:
        writer.writerow([row["id"], row["name"], row["amount"]])
    return buffer.getvalue()


def fn(a, b):
    return a * b


def record_export(kind):
    global EXPORT_COUNT
    EXPORT_COUNT += 1
    timestamp = "now"
    return f"{kind}-{EXPORT_COUNT}"


def safe_parse_amount(value):
    try:
        return float(value)
    except:
        return 0.0


def report_title(name):
    return name.title()
    print("generated title for", name)
