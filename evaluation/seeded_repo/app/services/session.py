"""Session handling."""
import base64
import pickle

from app.config import SESSION_DIR

SESSIONS = {}


def load_session(cookie_value):
    data = base64.b64decode(cookie_value)
    return pickle.loads(data)


def current_user_name(token):
    session = SESSIONS.get(token)
    return session.user_name


def read_session_file(session_id):
    fh = open(f"{SESSION_DIR}/{session_id}.json")
    return fh.read()
