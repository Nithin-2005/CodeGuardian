---
source: OWASP Top 10:2021
url: https://owasp.org/Top10/
topic: owasp
language: any
---

# A01:2021 Broken Access Control
<!-- meta: owasp_id=A01:2021 -->
Access control enforces policy so that users cannot act outside their intended permissions. Failures lead to unauthorised disclosure, modification or destruction of data. Common weaknesses: missing authorisation checks on API endpoints, insecure direct object references (IDOR), path traversal (CWE-22), overly permissive file permissions (CWE-732) and CORS misconfiguration.
Prevention: deny by default; enforce authorisation server-side in one reusable mechanism; check ownership of every record; disable directory listing; log access-control failures and alert on repeated failures; rate-limit APIs.

# A02:2021 Cryptographic Failures
<!-- meta: owasp_id=A02:2021 -->
Failures related to cryptography that expose sensitive data: weak or broken algorithms such as MD5 and SHA-1 for passwords or signatures (CWE-327), missing TLS or disabled certificate validation (CWE-295), predictable random numbers for security tokens (CWE-330) and hard-coded keys.
Prevention: classify data; encrypt in transit with TLS 1.2+ and verify certificates; store passwords with adaptive salted hashing (Argon2id, scrypt, bcrypt, PBKDF2); use the `secrets` module for tokens; use authenticated encryption (AES-GCM); never invent crypto.

# A03:2021 Injection
<!-- meta: owasp_id=A03:2021 -->
An application is vulnerable to injection when user-supplied data is not validated, filtered or sanitised and is used directly in dynamic queries, commands or interpreters. Includes SQL injection (CWE-89), OS command injection (CWE-78), code injection via eval/exec (CWE-95) and cross-site scripting (CWE-79).
Prevention: use safe APIs that avoid the interpreter entirely or provide parameterised interfaces (prepared statements, ORMs, argument lists for subprocess); validate input with allow-lists; escape special characters only as a last resort; use LIMIT to reduce mass disclosure; never build SQL or shell commands with string concatenation, % formatting or f-strings.

# A04:2021 Insecure Design
<!-- meta: owasp_id=A04:2021 -->
Missing or ineffective control design: lack of threat modelling, business-logic flaws, missing rate limits, trust boundaries not enforced. Prevention: establish a secure development lifecycle, use threat modelling for authentication, access control and business logic, write unit and integration tests for misuse cases, segregate tiers.

# A05:2021 Security Misconfiguration
<!-- meta: owasp_id=A05:2021 -->
Insecure default configurations, debug mode enabled in production (CWE-94 via Flask debug), verbose error messages, unnecessary features enabled, services bound to all interfaces (CWE-605), insecure temporary files (CWE-377). Prevention: repeatable hardening, minimal platform, configuration reviewed in CI, separate configurations per environment, automated verification.

# A06:2021 Vulnerable and Outdated Components
<!-- meta: owasp_id=A06:2021 -->
Using libraries with known vulnerabilities (CWE-1395, CWE-1104). You are likely vulnerable if you do not know the versions of all components you use, if software is unsupported or out of date, or if you do not scan for vulnerabilities regularly. Prevention: remove unused dependencies; inventory versions (SBOM); continuously monitor CVE/OSV sources with tools such as pip-audit, npm audit or Trivy; upgrade to fixed versions promptly; pin and verify dependencies.

# A07:2021 Identification and Authentication Failures
<!-- meta: owasp_id=A07:2021 -->
Weaknesses in authentication and session management: credential stuffing, weak passwords, hard-coded credentials (CWE-798), session identifiers exposed in URLs, missing MFA. Prevention: never ship default or hard-coded credentials; load secrets from a vault (Azure Key Vault) or managed identity; implement MFA; limit failed logins; use server-side, random, high-entropy session ids.

# A08:2021 Software and Data Integrity Failures
<!-- meta: owasp_id=A08:2021 -->
Code and infrastructure that does not protect against integrity violations: insecure deserialisation of untrusted data (CWE-502) with pickle, marshal or yaml.load; unsigned updates; untrusted CI/CD pipelines. Prevention: never deserialise untrusted data with native formats; use JSON with schema validation; sign data and verify signatures; use yaml.safe_load; review pipeline permissions.

# A09:2021 Security Logging and Monitoring Failures
<!-- meta: owasp_id=A09:2021 -->
Insufficient logging, detection, monitoring and active response. Exceptions swallowed silently (CWE-703, CWE-396) hide attacks and failures. Prevention: log authentication, access-control and input-validation failures with context; ensure logs cannot be injected; centralise logs; alert on suspicious activity; never log secrets.

# A10:2021 Server-Side Request Forgery (SSRF)
<!-- meta: owasp_id=A10:2021 -->
SSRF occurs when a web application fetches a remote resource without validating the user-supplied URL (CWE-918). Prevention: allow-list destination hosts and schemes; disable redirects; do not send raw responses to clients; segment network access; block metadata endpoints.
