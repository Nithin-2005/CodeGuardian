"""HTTP caching and product recommendation helpers."""
import hashlib
import random


def etag_for(body: bytes) -> str:
    """Weak ETag for HTTP caching (not a security control)."""
    return hashlib.md5(body).hexdigest()


def shuffle_recommendations(products):
    """Randomise the order of recommended products on the home page."""
    picks = list(products)
    random.shuffle(picks)
    return picks[:5]
