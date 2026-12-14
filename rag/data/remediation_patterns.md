---
source: CodeGuardian remediation patterns
url: internal://codeguardian/remediation
topic: remediation
language: python
---

# Fix pattern: SQL injection with string formatting
<!-- meta: cwe_id=CWE-89; language=python -->
Before: `cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)`
After: `cursor.execute("SELECT * FROM users WHERE name = ?", (name,))`
For ORDER BY: `ALLOWED = {"id", "created_at"}; col = sort if sort in ALLOWED else "id"; cursor.execute(f"SELECT * FROM orders WHERE status = ? ORDER BY {col}", (status,))`

# Fix pattern: OS command injection
<!-- meta: cwe_id=CWE-78; language=python -->
Before: `os.system("ping -c 1 " + host)`
After: `if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host): raise ValueError("bad host")` then `subprocess.run(["ping", "-c", "1", host], check=True, timeout=10)`

# Fix pattern: pickle deserialisation of cookies
<!-- meta: cwe_id=CWE-502; language=python -->
Before: `pickle.loads(base64.b64decode(cookie))`
After: `SessionModel.model_validate_json(serializer.loads(cookie))` using a signed serializer (itsdangerous) and a pydantic schema.

# Fix pattern: MD5 password hashing
<!-- meta: cwe_id=CWE-327; language=python -->
Before: `hashlib.md5(password.encode()).hexdigest()`
After: `from argon2 import PasswordHasher; PasswordHasher().hash(password)` (verify with `ph.verify(stored, password)`).

# Fix pattern: hard-coded secrets
<!-- meta: cwe_id=CWE-798; language=python -->
Before: `DB_PASSWORD = "Sup3r..."`
After: `DB_PASSWORD = SecretClient(vault_url, DefaultAzureCredential()).get_secret("db-password").value` or, better, use managed identity / Entra ID authentication for the database so no password exists. Rotate the leaked value.

# Fix pattern: None dereference
<!-- meta: cwe_id=CWE-476; language=python -->
Before: `session = SESSIONS.get(token); return session.user_name`
After: `session = SESSIONS.get(token); if session is None: raise PermissionError("unknown session"); return session.user_name`

# Fix pattern: off-by-one iteration
<!-- meta: cwe_id=CWE-193; language=python -->
Before: `for i in range(len(items) + 1): total += items[i]["price"]`
After: `total = sum(item["price"] * item["qty"] for item in items)`

# Fix pattern: resource leak
<!-- meta: cwe_id=CWE-772; language=python -->
Before: `fh = open(path); return fh.read()`
After: `with open(path, encoding="utf-8") as fh: return fh.read()`; for sqlite: `with closing(sqlite3.connect(DB)) as conn:`

# Fix pattern: mutable default argument
<!-- meta: cwe_id=CWE-1188; language=python -->
Before: `def add_item(item, cart=[]):`
After: `def add_item(item, cart=None): cart = [] if cart is None else cart`

# Fix pattern: division by empty collection
<!-- meta: cwe_id=CWE-369; language=python -->
Before: `return total / len(orders)`
After: `return total / len(orders) if orders else 0.0`

# Fix pattern: vulnerable dependency
<!-- meta: cwe_id=CWE-1395; language=python -->
Before: `PyYAML==5.3.1`
After: `PyYAML==6.0.2` (or the latest release); re-run pip-audit and the test suite.

# Fix pattern: bare except
<!-- meta: cwe_id=CWE-396; language=python -->
Before: `try: return float(value)\nexcept: return 0.0`
After: `try: return float(value)\nexcept (TypeError, ValueError): log.warning("invalid amount %r", value); return 0.0`
