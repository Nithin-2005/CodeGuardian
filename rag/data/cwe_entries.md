---
source: MITRE CWE (selected entries)
url: https://cwe.mitre.org/
topic: cwe
language: any
---

# CWE-89 Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)
<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021; severity_hint=critical -->
The product constructs all or part of an SQL command using externally-influenced input but does not neutralise special elements, so the input can modify the intended SQL command. Consequences: read or modify any data, bypass authentication, execute administrative operations. Mitigation: use prepared statements with bound parameters; never concatenate or format input into SQL; for identifiers such as ORDER BY columns map input to an allow-list of known column names.

# CWE-78 Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021; severity_hint=critical -->
The product builds an OS command using externally-influenced input without neutralising elements that can modify the command. With shell=True or os.system, characters such as ; | && $() allow arbitrary command execution. Mitigation: avoid the shell; call subprocess.run with an argument list and shell=False; validate input against a strict allow-list (for example a hostname regex); run with least privilege.

# CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code (Eval Injection)
<!-- meta: cwe_id=CWE-95; owasp_id=A03:2021; severity_hint=critical -->
Input is passed to eval() or exec(), allowing arbitrary code execution. Mitigation: use ast.literal_eval for literals, JSON parsing for data, or explicit dispatch tables.

# CWE-79 Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)
<!-- meta: cwe_id=CWE-79; owasp_id=A03:2021; severity_hint=major -->
User-controllable input is placed in output served to other users without neutralisation, allowing script execution in victims' browsers. Mitigation: contextual output encoding, template autoescaping, Content-Security-Policy, avoid innerHTML with untrusted data.

# CWE-798 Use of Hard-coded Credentials
<!-- meta: cwe_id=CWE-798; owasp_id=A07:2021; severity_hint=critical -->
The product contains hard-coded credentials such as a password, API key or cryptographic key. Anyone with access to the source, image or history can use them; rotation requires a code change. Mitigation: remove the secret, rotate it immediately, purge it from history, and load it at runtime from a secret store (Azure Key Vault) or use managed identity so that no secret is needed.

# CWE-502 Deserialization of Untrusted Data
<!-- meta: cwe_id=CWE-502; owasp_id=A08:2021; severity_hint=critical -->
The application deserialises untrusted data without verifying it. Python pickle, marshal, shelve and yaml.load with unsafe loaders can execute arbitrary code during loading. A pickled cookie or request body gives an attacker remote code execution. Mitigation: use JSON with schema validation; if objects must be signed, verify an HMAC before loading; use yaml.safe_load.

# CWE-327 Use of a Broken or Risky Cryptographic Algorithm
<!-- meta: cwe_id=CWE-327; owasp_id=A02:2021; severity_hint=major -->
Use of MD5, SHA-1, DES, RC4 or ECB mode for security purposes. MD5 password hashes are cracked at billions of guesses per second and lack salts. Mitigation: for passwords use Argon2id, scrypt, bcrypt or PBKDF2-HMAC-SHA256 with a per-user salt; for integrity use SHA-256; non-security uses such as cache keys or ETags are acceptable but should pass usedforsecurity=False.

# CWE-330 Use of Insufficiently Random Values
<!-- meta: cwe_id=CWE-330; owasp_id=A02:2021; severity_hint=minor -->
The random module is predictable and must not be used for tokens, passwords, session ids or nonces. Mitigation: use secrets.token_urlsafe, secrets.choice. Using random for shuffling UI content or simulations is not a security issue.

# CWE-295 Improper Certificate Validation
<!-- meta: cwe_id=CWE-295; owasp_id=A02:2021; severity_hint=major -->
TLS certificate validation disabled (verify=False, unverified SSL context) enables man-in-the-middle attacks. Mitigation: keep verification on; supply a CA bundle for private PKI.

# CWE-22 Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)
<!-- meta: cwe_id=CWE-22; owasp_id=A01:2021; severity_hint=critical -->
User input used in file paths can contain ../ sequences to escape the intended directory. Mitigation: resolve the path and verify it remains under the base directory; use allow-lists of file names; never pass raw input to open().

# CWE-476 NULL Pointer Dereference
<!-- meta: cwe_id=CWE-476; severity_hint=major -->
In Python, dereferencing None (attribute access or subscripting a value returned by dict.get, re.match or a database lookup that found nothing) raises AttributeError or TypeError and crashes the request. Mitigation: check for None, provide defaults, or raise a domain-specific error.

# CWE-193 Off-by-one Error
<!-- meta: cwe_id=CWE-193; severity_hint=major -->
A product calculates or uses an incorrect maximum or minimum value that is one more or one less than the correct value. range(len(seq) + 1) indexes past the end and raises IndexError. Mitigation: iterate directly over sequences or use range(len(seq)); add boundary tests.

# CWE-772 Missing Release of Resource after Effective Lifetime
<!-- meta: cwe_id=CWE-772; severity_hint=major -->
Files, sockets or locks opened but never closed exhaust descriptors under load. Mitigation: use context managers (with open(...) as fh) or try/finally.

# CWE-404 Improper Resource Shutdown or Release
<!-- meta: cwe_id=CWE-404; severity_hint=major -->
Database connections that are never closed leak connections and file locks. Mitigation: use connection context managers or connection pools and always close in finally blocks.

# CWE-369 Divide By Zero
<!-- meta: cwe_id=CWE-369; severity_hint=major -->
Dividing by the length of a collection that can be empty raises ZeroDivisionError. Mitigation: guard empty input and return a defined value or raise a clear error.

# CWE-1188 Initialization of a Resource with an Insecure Default (mutable default argument)
<!-- meta: cwe_id=CWE-1188; severity_hint=major -->
In Python, default argument values are evaluated once; a mutable default such as [] or {} is shared between calls and accumulates state across requests, leaking data between users. Mitigation: default to None and create a new object inside the function.

# CWE-703 Improper Check or Handling of Exceptional Conditions
<!-- meta: cwe_id=CWE-703; severity_hint=minor -->
Swallowing exceptions (except: pass) hides failures and attacks. Mitigation: catch specific exceptions, log with context, and re-raise or return explicit errors.

# CWE-396 Declaration of Catch for Generic Exception
<!-- meta: cwe_id=CWE-396; severity_hint=minor -->
A bare except also catches KeyboardInterrupt and SystemExit and masks programming errors. Mitigation: catch the specific exception types expected (for example ValueError).

# CWE-561 Dead Code
<!-- meta: cwe_id=CWE-561; severity_hint=minor -->
Code that can never be executed (statements after return or raise) misleads maintainers and may hide intended behaviour. Mitigation: remove it or fix the control flow.

# CWE-563 Assignment to Variable without Use
<!-- meta: cwe_id=CWE-563; severity_hint=info -->
A value is assigned but never read, indicating incomplete logic or leftover code. Mitigation: remove the variable or use it.

# CWE-1121 Excessive McCabe Cyclomatic Complexity
<!-- meta: cwe_id=CWE-1121; severity_hint=info -->
Functions with many branches are hard to test and frequently contain defects. Mitigation: split into smaller functions; use guard clauses and dispatch tables.

# CWE-1041 Use of Redundant Code
<!-- meta: cwe_id=CWE-1041; severity_hint=info -->
Duplicated logic must be fixed in several places and drifts over time. Mitigation: extract a shared function.

# CWE-1064 Invokable Control Element with Signature Containing an Excessive Number of Parameters
<!-- meta: cwe_id=CWE-1064; severity_hint=info -->
Functions with many parameters are error-prone to call. Mitigation: group parameters into a dataclass or configuration object.

# CWE-1124 Excessively Deep Nesting
<!-- meta: cwe_id=CWE-1124; severity_hint=info -->
Deeply nested conditionals reduce readability and hide edge cases. Mitigation: invert conditions and return early; extract helpers.

# CWE-1395 Dependency on Vulnerable Third-Party Component
<!-- meta: cwe_id=CWE-1395; owasp_id=A06:2021; severity_hint=major -->
The product depends on a third-party component that contains a known vulnerability. Mitigation: upgrade to the fixed version reported by the advisory; monitor dependencies continuously; remove unused packages.

# CWE-94 Improper Control of Generation of Code (Code Injection)
<!-- meta: cwe_id=CWE-94; owasp_id=A05:2021; severity_hint=major -->
Running Flask or Werkzeug with debug=True exposes an interactive debugger that allows code execution. Mitigation: disable debug outside local development.

# CWE-732 Incorrect Permission Assignment for Critical Resource
<!-- meta: cwe_id=CWE-732; owasp_id=A01:2021; severity_hint=major -->
World-writable files (chmod 0o777) allow tampering. Mitigation: use least-privilege modes such as 0o600.
