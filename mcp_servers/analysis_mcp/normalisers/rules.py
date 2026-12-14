"""Deterministic rule catalogue: maps analyser rule ids to the CodeGuardian taxonomy
(category, severity, CWE, OWASP, title, fix). No LLM is involved in this mapping."""
from __future__ import annotations

V, B, S, E = "vulnerability", "bug", "code_smell", "error"
CRIT, MAJ, MIN, INFO = "critical", "major", "minor", "info"

A01 = "A01:2021 Broken Access Control"
A02 = "A02:2021 Cryptographic Failures"
A03 = "A03:2021 Injection"
A04 = "A04:2021 Insecure Design"
A05 = "A05:2021 Security Misconfiguration"
A06 = "A06:2021 Vulnerable and Outdated Components"
A07 = "A07:2021 Identification and Authentication Failures"
A08 = "A08:2021 Software and Data Integrity Failures"
A09 = "A09:2021 Security Logging and Monitoring Failures"

# rule_id -> (category, severity, cwe, owasp, title, suggested_fix)
RULES: dict[str, tuple[str, str, str | None, str | None, str, str]] = {
    # ---------------- Bandit ----------------
    "B102": (V, MAJ, "CWE-95", A03, "Use of exec() on dynamic input", "Remove exec(); dispatch to known functions explicitly."),
    "B103": (V, MAJ, "CWE-732", A01, "Overly permissive file permissions", "Use restrictive modes such as 0o600 / 0o750."),
    "B104": (V, MIN, "CWE-605", A05, "Service bound to all interfaces", "Bind to 127.0.0.1 or a configured interface."),
    "B105": (V, CRIT, "CWE-798", A07, "Hard-coded password or secret", "Load the secret from Azure Key Vault or an environment variable at runtime."),
    "B106": (V, CRIT, "CWE-798", A07, "Hard-coded password passed as argument", "Load the secret from Azure Key Vault or an environment variable at runtime."),
    "B107": (V, CRIT, "CWE-798", A07, "Hard-coded password as default argument", "Remove the default; inject the secret from configuration."),
    "B108": (V, MIN, "CWE-377", A05, "Insecure temporary file location", "Use tempfile.mkstemp() / TemporaryDirectory()."),
    "B110": (S, MIN, "CWE-703", None, "Exception swallowed with try/except/pass", "Handle or log the exception; catch specific exception types."),
    "B112": (S, MIN, "CWE-703", None, "Exception swallowed with try/except/continue", "Log the failure and catch specific exception types."),
    "B201": (V, MAJ, "CWE-94", A05, "Flask app run with debug=True", "Never enable debug in deployed code; read it from configuration."),
    "B301": (V, CRIT, "CWE-502", A08, "Insecure deserialisation with pickle", "Never unpickle untrusted data; use json or a schema-validated format."),
    "B302": (V, CRIT, "CWE-502", A08, "Insecure deserialisation with marshal", "Use json with schema validation for untrusted data."),
    "B303": (V, MAJ, "CWE-327", A02, "Weak hash algorithm (MD5/SHA1)", "Use hashlib.sha256 for integrity, and bcrypt/argon2/scrypt for passwords."),
    "B304": (V, MAJ, "CWE-327", A02, "Insecure cipher", "Use AES-GCM from the cryptography package."),
    "B305": (V, MAJ, "CWE-327", A02, "Insecure cipher mode", "Use an authenticated mode such as AES-GCM."),
    "B306": (V, MIN, "CWE-377", A05, "Insecure use of mktemp", "Use tempfile.mkstemp()."),
    "B307": (V, CRIT, "CWE-95", A03, "Use of eval() on dynamic input", "Use ast.literal_eval for literals or explicit parsing."),
    "B311": (V, MIN, "CWE-330", A02, "Non-cryptographic random generator", "Use the secrets module for tokens and security decisions."),
    "B312": (V, MAJ, "CWE-319", A02, "Telnet usage (cleartext)", "Use SSH or TLS-protected protocols."),
    "B321": (V, MAJ, "CWE-319", A02, "FTP usage (cleartext)", "Use SFTP/FTPS."),
    "B323": (V, MAJ, "CWE-295", A02, "Unverified SSL context", "Use ssl.create_default_context() with verification."),
    "B324": (V, MAJ, "CWE-327", A02, "Weak hash algorithm (MD5/SHA1)", "Use hashlib.sha256 for integrity, and bcrypt/argon2/scrypt for passwords."),
    "B501": (V, MAJ, "CWE-295", A02, "TLS certificate verification disabled", "Remove verify=False; trust a CA bundle instead."),
    "B506": (V, CRIT, "CWE-502", A08, "Unsafe YAML load", "Use yaml.safe_load()."),
    "B601": (V, CRIT, "CWE-78", A03, "Shell command injection via paramiko", "Avoid shell commands built from input; validate and quote arguments."),
    "B602": (V, CRIT, "CWE-78", A03, "OS command injection (subprocess with shell=True)", "Pass an argument list with shell=False and validate inputs: subprocess.run(['ping', '-c', '1', host], check=True)."),
    "B604": (V, CRIT, "CWE-78", A03, "Function call with shell=True", "Pass an argument list with shell=False."),
    "B605": (V, CRIT, "CWE-78", A03, "OS command injection (os.system / shell)", "Replace os.system with subprocess.run([...], shell=False) and validate inputs."),
    "B608": (V, CRIT, "CWE-89", A03, "SQL injection through string-built query", "Use a parameterised query: cursor.execute(\"SELECT ... WHERE name = ?\", (name,))."),
    "B609": (V, MIN, "CWE-78", A03, "Wildcard injection in shell command", "Avoid wildcards in shell commands; pass explicit file lists."),
    "B610": (V, CRIT, "CWE-89", A03, "SQL injection via Django extra()", "Use the ORM's parameterised APIs."),
    "B611": (V, CRIT, "CWE-89", A03, "SQL injection via Django RawSQL", "Use parameters with RawSQL."),
    "B701": (V, MAJ, "CWE-79", A03, "Jinja2 autoescape disabled", "Enable autoescape (select_autoescape())."),
    "B702": (V, MAJ, "CWE-79", A03, "Mako templates without escaping", "Use default filters that escape HTML."),
    "B703": (V, MAJ, "CWE-79", A03, "Django mark_safe on dynamic content", "Escape content before marking it safe."),
    # ---------------- Ruff ----------------
    "F401": (S, INFO, None, None, "Unused import", "Remove the unused import."),
    "F403": (S, MIN, None, None, "Wildcard import", "Import the names you use explicitly."),
    "F811": (S, MIN, None, None, "Redefinition of unused name", "Remove or rename the duplicate definition."),
    "F821": (E, MAJ, "CWE-457", None, "Undefined name", "Define or import the name before use."),
    "F841": (S, INFO, "CWE-563", None, "Unused local variable", "Remove the assignment or use the value."),
    "E711": (S, MIN, None, None, "Comparison to None with ==", "Use 'is None' / 'is not None'."),
    "E722": (S, MIN, "CWE-396", None, "Bare except clause", "Catch specific exceptions and log them."),
    "B006": (B, MAJ, "CWE-1188", None, "Mutable default argument", "Use None as the default and create the object inside the function."),
    "B008": (B, MIN, None, None, "Function call in default argument", "Evaluate the default inside the function body."),
    "B904": (S, INFO, None, None, "raise without from inside except", "Use 'raise ... from err' to keep the cause."),
    "C901": (S, INFO, "CWE-1121", None, "Function is too complex", "Split the function into smaller units with single responsibilities."),
    "PLR0913": (S, INFO, "CWE-1064", None, "Too many function parameters", "Group related parameters into a dataclass or object."),
    "PLR0912": (S, INFO, "CWE-1121", None, "Too many branches", "Use early returns or a dispatch table."),
    "PLW0603": (S, MIN, None, None, "Use of global statement", "Pass state explicitly or encapsulate it in a class."),
    # ---------------- CodeGuardian AST rules ----------------
    "CG-B001": (B, MAJ, "CWE-193", None, "Off-by-one error in loop bound", "Iterate with range(len(seq)) or directly over the sequence."),
    "CG-B002": (B, MAJ, "CWE-476", None, "Possible None dereference", "Check the value for None before using it, or provide a default."),
    "CG-B003": (B, MAJ, "CWE-772", None, "Resource leak: file not closed", "Use a context manager: with open(path) as fh: ..."),
    "CG-B004": (B, MAJ, "CWE-404", None, "Resource leak: connection not closed", "Use a context manager or close the connection in a finally block."),
    "CG-B005": (B, MAJ, "CWE-369", None, "Possible division by zero", "Guard against an empty collection before dividing."),
    "CG-S001": (S, INFO, None, None, "Function is too long", "Split the function into smaller, named helpers."),
    "CG-S002": (S, INFO, "CWE-1124", None, "Deeply nested code", "Reduce nesting with guard clauses and helper functions."),
    "CG-S003": (S, INFO, "CWE-1041", None, "Duplicated code", "Extract the shared logic into one function."),
    "CG-S004": (S, MIN, "CWE-561", None, "Unreachable (dead) code", "Remove the statements after return/raise."),
    "CG-S005": (S, INFO, None, None, "Poor naming", "Use descriptive snake_case names that state intent."),
    # ---------------- Secrets / dependencies ----------------
    "SECRET": (V, CRIT, "CWE-798", A07, "Hard-coded secret", "Revoke the secret, remove it from history and load it from Azure Key Vault."),
    "DEP-VULN": (V, MAJ, "CWE-1395", A06, "Vulnerable dependency", "Upgrade to the fixed version listed in the advisory."),
}

# Bandit rules that are noisy or purely informational and are not reported.
BANDIT_SKIP = {"B101", "B403", "B404", "B603", "B606", "B607", "B105_test"}
# Injection rules whose severity drops when the analyser itself says the input is literal.
LITERAL_SENSITIVE = {"B602", "B604", "B605", "B608", "B609"}


def lookup(rule_id: str):
    return RULES.get(rule_id)
