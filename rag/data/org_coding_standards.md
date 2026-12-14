---
source: Acme Engineering Coding Standards v3 (sample organisation standard)
url: internal://standards/coding-v3
topic: org-standard
language: python
---

# ORG-SEC-001 Parameterised data access
<!-- meta: rule_id=ORG-SEC-001; mandatory=true; cwe_id=CWE-89 -->
All database access MUST use parameterised queries or the approved ORM. String-built SQL is a release blocker regardless of whether the input is believed to be trusted.

# ORG-SEC-002 No secrets in source
<!-- meta: rule_id=ORG-SEC-002; mandatory=true; cwe_id=CWE-798 -->
Credentials, keys and tokens MUST NOT appear in source code, configuration files in the repository, container images or logs. Services MUST use managed identity; remaining secrets are read from Azure Key Vault at runtime. A leaked secret is rotated within 24 hours.

# ORG-SEC-003 No shell execution with external input
<!-- meta: rule_id=ORG-SEC-003; mandatory=true; cwe_id=CWE-78 -->
shell=True and os.system are forbidden in production code. Use subprocess with argument lists and validated inputs.

# ORG-SEC-004 Safe serialisation formats
<!-- meta: rule_id=ORG-SEC-004; mandatory=true; cwe_id=CWE-502 -->
Only JSON (validated with pydantic) may cross a trust boundary. pickle is allowed only for data the service itself wrote to private storage.

# ORG-SEC-005 Approved cryptography
<!-- meta: rule_id=ORG-SEC-005; mandatory=true; cwe_id=CWE-327 -->
Passwords use Argon2id. Integrity uses SHA-256 or better. MD5/SHA-1 are permitted only for non-security identifiers (cache keys, ETags) and must be marked usedforsecurity=False.

# ORG-DEP-001 Dependency policy
<!-- meta: rule_id=ORG-DEP-001; mandatory=true; cwe_id=CWE-1395 -->
Dependencies are pinned. A dependency with a known vulnerability of high or critical severity and an available fix blocks the merge. Others must be fixed within 30 days.

# ORG-ERR-001 Error handling
<!-- meta: rule_id=ORG-ERR-001; mandatory=true; cwe_id=CWE-396 -->
Bare except is forbidden. Exceptions are caught by type, logged with the correlation id, and either handled or re-raised. Swallowing exceptions requires a comment explaining why.

# ORG-LOG-001 Logging
<!-- meta: rule_id=ORG-LOG-001; mandatory=true -->
Use the structured logger with the correlation id. Never log secrets, tokens or personal data. Security-relevant failures (authentication, authorisation, validation) are logged at WARNING.

# ORG-STY-001 Naming
<!-- meta: rule_id=ORG-STY-001; mandatory=false -->
Functions and variables use descriptive snake_case names that express intent (`calculate_order_total`, not `fn` or `do`). Single-letter names are allowed only for loop indices and comprehensions.

# ORG-STY-002 Function size and complexity
<!-- meta: rule_id=ORG-STY-002; mandatory=false; cwe_id=CWE-1121 -->
Functions should stay under 50 lines, at most 6 parameters, cyclomatic complexity of 10 or less and nesting depth of 4 or less. Larger functions need a justification in review.

# ORG-STY-003 No dead or duplicated code
<!-- meta: rule_id=ORG-STY-003; mandatory=false; cwe_id=CWE-1041 -->
Remove unused imports, variables and unreachable code. Duplicate logic is extracted into shared helpers. Wildcard imports and global statements are not allowed.

# ORG-RES-001 Resource handling
<!-- meta: rule_id=ORG-RES-001; mandatory=true; cwe_id=CWE-772 -->
Files, sockets and database connections are always opened with a context manager.
