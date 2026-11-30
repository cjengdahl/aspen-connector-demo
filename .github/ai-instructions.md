# AI Code Assistant Security and Coding Instructions

- Quick checklist of planned revisions
  - Treat all server/HTTP-derived data as tainted; never inline into SQL.
  - Require parameterized queries or ORMs for every DB access; forbid string concatenation or f-strings for SQL construction.
  - Enforce whitelist-based validation for identifiers (table/column names) and type/length checks for values.
  - Add CI/static-analysis rules (Semgrep/Bandit) and fail builds on SQLi findings; include example rule snippets.
  - Provide secure and insecure Python examples and require tests that exercise DB access and taint flows.

## Purpose and Scope
This instruction file defines mandatory behaviors for the AI Code Assistant tool to prevent generation of code that could introduce SQL Injection (CWE-89). It applies to all code the assistant generates that interacts with databases (queries, ORM usage, migrations, raw SQL), and to code that handles data from server/HTTP sources (query params, path params, headers, cookies, request bodies).

## High-level Policy (must-follow)
- All values originating from external or server/HTTP sources are considered tainted. The assistant must not produce code that directly concatenates, interpolates, or formats tainted values into SQL text.
- All DB queries must use parameterized queries, prepared statements, or an ORM that binds parameters safely. Raw SQL string building with user input is forbidden.
- When user input must affect SQL structure (table/column names, ORDER BY direction), only allow mapping via explicit whitelists; never accept raw identifiers.
- Insecure examples must be avoided. When asked to show insecure code, the assistant must clearly label it as insecure and follow immediately with a secure replacement.
- The assistant must add or recommend static analysis and testing where possible (e.g., Semgrep, Bandit) and include CI integration suggestions to block regressions.

## Tainted Sources (treat all as unsafe by default)
Mark as tainted: request.args, request.form, request.json, request.get_json(), request.cookies, request.headers, request.query_params, request.path_params, environ or server variables, command-line args, file uploads, external APIs. Any data derived from these must be parameterized or validated before use.

## Forbidden Patterns (do not generate)
- String concatenation or interpolation into SQL:
  - Python examples to forbid:
    - cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
    - cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    - cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
- Directly embedding request data into SQL or building queries using unescaped user input.
- Trusting client-provided identifiers (table/column) without whitelist mapping.

## Required Secure Patterns and Examples
- Use DB driver parameter binding (examples below). Always pass parameters separately from the SQL string.

Python (sqlite3):
```python
# Secure: parameterized
cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
```

Python (psycopg2 / psycopg2-binary):
```python
# Secure: parameterized
cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
```

Python (asyncpg):
```python
# Secure: parameterized with $1, $2 placeholders
await conn.fetchrow("SELECT * FROM users WHERE id = $1", user_id)
```

Python using SQLAlchemy ORM:
```python
# Secure: using ORM query binding
user = session.query(User).filter(User.username == username).one_or_none()
```

Python using SQLAlchemy Core with text and bindparams:
```python
from sqlalchemy import text
stmt = text("SELECT * FROM users WHERE id = :id")
result = connection.execute(stmt, {"id": user_id})
```

- When constructing dynamic identifiers (table/column names) use explicit mapping:
```python
# Never do: f"SELECT * FROM {user_table}"
ALLOWED_TABLES = {"users": "users", "orders": "orders"}
table_key = request.args.get("table")
table = ALLOWED_TABLES.get(table_key)
if not table:
    raise ValueError("invalid table")
query = f"SELECT * FROM {table} WHERE id = %s"  # table is from whitelist; values must still be parameterized
cur.execute(query, (id_value,))
```

## Input Validation and Sanitization
- Prefer strict type checking and whitelists:
  - For identifiers (table/column/sort fields): map user values to internal constants in code. Reject unknown keys.
  - For numeric values: cast to int/float and validate bounds.
  - For enumerations: validate against an explicit set.
  - For strings: apply length limits, encoding normalization; however, do not use escaping as substitute for parameterization.
- Never attempt to escape SQL syntax manually as a primary defense.

## Error Handling and Logging
- Do not leak raw SQL queries or parameter values containing sensitive info in logs or error messages.
- Log only non-sensitive context; sanitize or redact parameter values when necessary.
- On DB errors, return safe, generic error messages to callers.

## Static Analysis & CI Requirements
- Generated code must include or the project must enable static analysis checks that catch SQLi patterns. Recommended tools and example rules:
  - Bandit for Python (ensure it's run in CI).
  - Semgrep with rules that flag string concatenation in execute/execute_query calls and f-strings used to build SQL.
- Example minimal Semgrep rule to integrate (add to repo CI):
```yaml
rules:
  - id: python-sqli-string-concat
    patterns:
      - pattern: $DB.execute($SQL + $PAYLOAD)
      - pattern: $DB.execute($SQL % $PAYLOAD)
      - pattern: $DB.execute(f"$SQL")
    message: "Potential SQL injection: avoid concatenation or f-strings; use parameterized queries"
    languages: [python]
    severity: ERROR
```
- CI must fail the build or PR if any high-severity SQLi findings are present.

## Testing Requirements
- Generated code should include unit/integration tests for DB access demonstrating safe parameter usage and validating that tainted sources cannot produce modified SQL text.
- Include tests for whitelist enforcement on identifiers.
- Consider property-based tests or fuzzing for critical DB-facing code paths.

## Developer / Assistant Behavior Rules
- If tasked to write SQL-containing code, the assistant must:
  - Ask clarifying questions if it's unclear whether inputs are tainted.
  - Default to parameterized approach and provide explicit examples.
  - Refuse to generate code that concatenates user input into SQL; instead propose a secure alternative.
- When presenting examples for learning, always label insecure patterns and immediately provide secure replacements.

## Enforcement in Generated Code (templates and comments)
- The assistant should insert short inline comments where DB calls occur to indicate that parameters are bound and inputs validated. Example:
```python
# Using parameterized query; `username` is treated as tainted and passed as a bound parameter.
cur.execute("SELECT * FROM users WHERE username = %s", (username,))
```

## Example: Insecure vs Secure (must always include secure)
Insecure (must not be generated without strong warning and disablement):
```python
# INSECURE: DO NOT GENERATE - vulnerable to SQLi
username = request.args.get("username")  # tainted
sql = "SELECT * FROM users WHERE username = '%s'" % username
cur.execute(sql)
```

Secure (required pattern):
```python
# SECURE: parameterized binding
username = request.args.get("username")  # tainted
cur.execute("SELECT * FROM users WHERE username = %s", (username,))
```

## PR / Review Checklist (for assistant to include as PR guidance)
- Ensure every DB call uses parameter binding or ORM binding.
- Confirm all external inputs are validated or mapped from whitelists.
- Run static analysis (Semgrep/Bandit) and attach results to PR.
- Add or update unit/integration tests covering taint flows.
- Include short note in PR description: "Security: validated inputs/whitelist for identifiers and parameterized DB access to prevent SQL injection (CWE-89)."

## Dependencies and Best Practices
- Prefer maintained DB libraries and ORMs (e.g., psycopg2, asyncpg, SQLAlchemy). Keep versions up-to-date.
- If raw SQL is required for performance, still use driver bound parameters and rigorous review.
- Consider using parameterized query builders or ORM methods rather than textual SQL.

## Conclusion / Summary for the Assistant
- Always treat server/HTTP data as tainted.
- Never inline user data into SQL—use parameterization or ORM binding.
- Use whitelists for dynamic SQL structure, and avoid manual escaping.
- Integrate static checks and CI gates to prevent regressions.
- When in doubt, ask the developer and refuse to generate insecure patterns.