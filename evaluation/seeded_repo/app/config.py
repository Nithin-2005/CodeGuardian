"""Application configuration."""
import os

API_BASE_URL = "https://api.acme-shop.internal"
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD")

AWS_ACCESS_KEY_ID = "AKIAQ3EGRSTUVWXY2345"
DB_PASSWORD = "Sup3rS3cretPassw0rd!"

DB_PATH = os.environ.get("ACME_DB", "acme.db")
SESSION_DIR = os.environ.get("ACME_SESSIONS", "/var/lib/acme/sessions")
PAGE_SIZE = 25
