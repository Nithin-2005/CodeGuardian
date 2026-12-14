---
source: Python Secure Coding Guide (OWASP Cheat Sheet Series summary)
url: https://cheatsheetseries.owasp.org/
topic: secure-coding
language: python
---

# Building SQL queries safely in Python
<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021 -->
Always pass user input as parameters to the database driver: `cursor.execute("SELECT * FROM users WHERE name = ?", (name,))` for sqlite3, or `%s` placeholders for psycopg2 and PyMySQL. Never use f-strings, % formatting, str.format or concatenation to build SQL. Table and column names cannot be parameterised: map user input to an allow-list, for example `sort_col = {"id": "id", "date": "created_at"}[sort]`. ORMs such as SQLAlchemy parameterise automatically unless text() is used with formatting.

# Running OS commands safely in Python
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021 -->
Use `subprocess.run([...], shell=False, check=True, timeout=...)` with an argument list. Do not use os.system, os.popen or shell=True with any value derived from input. Validate arguments (for example a hostname with `re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host)`) and prefer library calls (socket.gethostbyname) to shelling out. A literal command with shell=True and no input is low risk but still discouraged.

# Deserialisation in Python
<!-- meta: cwe_id=CWE-502; owasp_id=A08:2021 -->
pickle, cPickle, dill, shelve and marshal execute code while loading; never load them from cookies, request bodies, message queues or files an attacker can write. Use json.loads plus schema validation (pydantic). For YAML use yaml.safe_load. For signed session data use itsdangerous or the framework's signed session.

# Password storage in Python
<!-- meta: cwe_id=CWE-327; owasp_id=A02:2021 -->
Hash passwords with argon2-cffi (Argon2id), bcrypt or hashlib.scrypt / hashlib.pbkdf2_hmac('sha256', pw, salt, 600_000) with a random per-user salt from secrets.token_bytes(16). MD5 and SHA-1 are unacceptable for passwords. Use hmac.compare_digest to compare hashes.

# Secrets management in Python services
<!-- meta: cwe_id=CWE-798; owasp_id=A07:2021 -->
Read secrets from environment variables injected by the platform, or from Azure Key Vault using azure-identity's DefaultAzureCredential / ManagedIdentityCredential and azure-keyvault-secrets. Never commit secrets; add secret scanning (Gitleaks) to pre-commit and CI; rotate any secret that reached version control.

# Randomness in Python
<!-- meta: cwe_id=CWE-330; owasp_id=A02:2021 -->
Use the secrets module (secrets.token_urlsafe(32), secrets.choice) for anything security-related: tokens, passwords, reset links, OTPs. The random module is fine for simulations, shuffling display order and sampling.

# Error handling and resource management in Python
<!-- meta: cwe_id=CWE-703 -->
Catch specific exceptions, log them with context and never use a bare except. Use `with` for files, locks, sockets and database connections so they are released even when exceptions occur. Avoid mutable default arguments; use None and create the object inside the function.

# Path handling in Python
<!-- meta: cwe_id=CWE-22; owasp_id=A01:2021 -->
Resolve user-provided paths with pathlib: `p = (BASE / name).resolve(); if BASE not in p.parents: raise ValueError`. Reject absolute paths and NUL bytes.
