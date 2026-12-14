---
source: JavaScript / Node.js Secure Coding Guide (OWASP Cheat Sheet Series summary)
url: https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html
topic: secure-coding
language: javascript
---

# SQL queries in Node.js
<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021 -->
Use placeholders: `db.query("SELECT * FROM users WHERE id = $1", [id])` (pg) or `?` with mysql2. Never interpolate template literals into SQL.

# Command execution in Node.js
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021 -->
Prefer child_process.execFile or spawn with an argument array over exec, which runs a shell. Validate inputs with allow-lists.

# eval and dynamic code in JavaScript
<!-- meta: cwe_id=CWE-95; owasp_id=A03:2021 -->
Avoid eval, new Function and setTimeout with strings. Parse data with JSON.parse.

# Cross-site scripting in browser code
<!-- meta: cwe_id=CWE-79; owasp_id=A03:2021 -->
Use textContent instead of innerHTML for untrusted data; rely on framework escaping (React escapes by default; avoid dangerouslySetInnerHTML); deploy a Content-Security-Policy.

# Dependencies in Node.js
<!-- meta: cwe_id=CWE-1395; owasp_id=A06:2021 -->
Run npm audit in CI, commit lock files, remove unused packages and upgrade vulnerable packages to patched versions.
