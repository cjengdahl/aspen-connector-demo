# AI Code Assistant: Secure Coding & Generation Guidelines (prevent SQL Injection / CWE-89)

- Quick revision checklist:
  - Treat all server-supplied data (HTTP params, headers, cookies, path segments, JSON bodies) as tainted by default; never interpolate directly into SQL.
  - Require parameterized queries or ORM APIs for every generated DB access; forbid string interpolation/concatenation into SQL.
  - Provide secure code examples (psycopg2, SQLAlchemy, Django ORM) and explicit insecure patterns to avoid.
  - Add generation-time rules for the assistant (prompt-time checks, ask clarifying questions, refuse unsafe code).
  - Integrate CI/static checks and unit tests that validate absence of SQL-injection patterns and verify parameter binding.

## Purpose and Scope
These instructions update the AI Code Assistant tool to eliminate SQL Injection (CWE-89) risk in generated Python code. They apply to all code generation involving databases, direct SQL, and any use of server/HTTP-derived inputs. The assistant must follow these rules when producing code, examples, or templates.

## High-level Policies for the Assistant
- Assume user-supplied or server-provided values are untrusted/tainted unless explicitly annotated as safe by a human reviewer.
- Never generate code that constructs SQL statements by embedding untrusted values via string concatenation, f-strings, str.format, or %-formatting.
- Always prefer parameterized queries, prepared statements, or ORM query builders that bind parameters separately from SQL text.
- If identifiers (table/column names) must be dynamic, require an allowlist mapping validated server-side; do not interpolate raw identifiers from HTTP parameters.
- If a user requests insecure patterns (e.g., "quick and dirty" SQL), the assistant must refuse and provide a secure alternative and a short explanation.

## Assistant Generation Rules (behavior)
- Before generating DB-related code, explicitly check for server or HTTP input sources (request.args, request.form, request.json, os.environ, request.headers, path params) and mark them tainted.
- If a prompt implies building SQL using those values, ask a clarifying question or produce a secure canonical pattern using parameter binding.
- Embed clear comments in generated code marking inputs as untrusted and indicating the parameter-binding step.
- Do not produce code examples that suppress or disable database driver protections (e.g., turning off param binding features).
- In code scaffolds, include a note to run static analysis and security tests as part of CI.

## Secure Coding Guidelines (must be used in generated Python code)
- Prefer ORM or query-API usage:
  - Django ORM:
    ```python
    # secure: Django ORM uses parameter binding internally
    users = User.objects.filter(email=request.GET.get("email"))
    ```
  - SQLAlchemy Core / ORM:
    ```python
    # secure: use bind params
    from sqlalchemy import text
    stmt = text("SELECT * FROM users WHERE email = :email")
    result = conn.execute(stmt, {"email": request.args.get("email")})
    ```
  - psycopg2 / DB-API:
    ```python
    # secure: pass parameters separately, do NOT format into the query string
    cur.execute("SELECT * FROM users WHERE id = %s AND status = %s", (user_id, status))
    ```
- Explicitly forbidden unsafe patterns (do not generate):
  ```python
  # unsafe: DO NOT GENERATE
  cur.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
  cur.execute("SELECT * FROM users WHERE name = '%s'" % user_input)
  cur.execute("SELECT * FROM users WHERE name = {}".format(user_input))
  sql = "SELECT * FROM " + table + " WHERE id = " + id  # unsafe if any part is untrusted
  ```
- Handling dynamic identifiers (tables/columns):
  - Never accept raw identifier strings from untrusted input.
  - Use an allowlist mapping:
    ```python
    # safe mapping approach
    ALLOWED_TABLES = {"users": "users", "orders": "orders"}
    table_key = request.args.get("table")  # untrusted
    table = ALLOWED_TABLES.get(table_key)
    if not table:
        raise ValueError("invalid table")
    stmt = text(f"SELECT * FROM {table} WHERE id = :id")  # table from allowlist only
    conn.execute(stmt, {"id": request.args.get("id")})
    ```
  - When quoting identifiers is required, use the DB driver's identifier-quoting helpers or parameterized ORM constructs—do not build identifiers from raw strings.

## Input Validation and Sanitization (for generated code)
- Validate types, length, and format (allowlist/regex) for all HTTP params before use:
  ```python
  # example validation
  from pydantic import BaseModel, ValidationError

  class QueryParams(BaseModel):
      id: int
      email: str  # add email validation if needed

  try:
      params = QueryParams(id=request.args.get("id"), email=request.args.get("email"))
  except ValidationError:
      # handle invalid input
      abort(400)
  ```
- Treat missing or malformed input as an error; do not attempt to "fix" values by simple string manipulation and then embed them into SQL.

## Examples: Insecure vs Secure (for assistant to emit where helpful)
- Insecure (do not emit):
  ```python
  # INSECURE - vulnerable to SQLi
  q = "SELECT * FROM products WHERE name = '" + request.args.get("q") + "'"
  cur.execute(q)
  ```
- Secure alternative (emit this):
  ```python
  # SECURE - parameterized
  cur.execute("SELECT * FROM products WHERE name = %s", (request.args.get("q"),))
  ```

## CI, Static Analysis, and Linting Requirements for Generated Repos
- Generated projects should include or reference static analysis tools in CI that detect SQL injection patterns:
  - Add bandit/pylint rules and SAST scans that flag DB-API execute calls with string concatenation or f-strings.
  - Example Bandit plugin config or sample checks should be included in templates.
- Provide (or instruct to add) a simple grep/static rule to fail CI on banned patterns:
  - Reject patterns such as:
    - execute(f, .*) with f-strings containing request/http variables
    - execute\(.+%s.+% request
    - .format\(|\+ request\.
  - Example CI snippet:
    ```bash
    # fail if common unsafe SQL patterns appear in Python files
    if grep -E "execute\((f\"|f'|\".*\{.*request|'.*\{.*request|\+ *request|% *request|\.format\(" -R src/; then
      echo "Potential SQL injection patterns detected"; exit 1
    fi
    ```

## Unit/Integration Tests (required in generated examples)
- Include tests that assert parameter binding is used and that malicious inputs do not change SQL semantics. Example pytest snippet:
  ```python
  def test_query_is_parameterized(monkeypatch):
      executed = {}
      def fake_execute(query, params=None):
          executed['query'] = query
          executed['params'] = params
      # monkeypatch DB cursor execute to capture query+params...
      # call the function that builds/executes query with a malicious payload
      assert "%s" in executed['query'] or ":param" in executed['query']
      assert isinstance(executed['params'], (list, tuple, dict))
  ```

## Prompt Engineering & Tool Configuration (how the AI assistant should be constrained)
- Default prompt constraints:
  - "Treat inputs originating from request.*, flask.request, bottle.request, aiohttp request, HTTP headers, cookies, path parameters, or server environment as tainted."
  - "Do not generate SQL that concatenates or formats any tainted value into the SQL string. Use parameterized queries or ORM binding instead."
  - "If a user requests dynamic identifiers, require allowlist validation logic and explicitly show the allowlist code."
  - "If asked to produce obfuscated/short/insecure code, refuse and provide secure patterns and rationale."
- Generation templates must include safe DB connection examples (parameter binding) and sample comments pointing to OWASP and CWE-89.

## Review, Approval, and Exceptions
- Any exception to these rules (e.g., legacy code requiring non-parameterized identifiers) must:
  - Be documented with an explicit security rationale.
  - Require a human security reviewer sign-off.
  - Include accompanying compensating controls (strict allowlist, immutable configuration, least privilege DB user).
- The assistant should annotate generated exception cases with TODO comments and a link to relevant security documentation.

## References and Remediation Notes (for maintainers)
- Cite CWE-89 and OWASP SQL Injection guidance in generated comments when helpful.
- Encourage teams to adopt DB user least privilege, encrypted connections, and consistent logging/monitoring for suspicious query patterns.

## Minimal Examples to Emit (canonical safe snippets)
- psycopg2 (DB-API):
  ```python
  cur.execute("INSERT INTO users (name, email) VALUES (%s, %s)", (name, email))
  ```
- SQLAlchemy text():
  ```python
  from sqlalchemy import text
  stmt = text("SELECT * FROM items WHERE sku = :sku")
  result = conn.execute(stmt, {"sku": sku})
  ```
- Django ORM:
  ```python
  items = Item.objects.filter(sku=request.GET.get("sku"))
  ```

By following these instructions, the AI Code Assistant will avoid generating code vulnerable to SQL Injection and will produce safer, auditable patterns for handling untrusted inputs in Python projects.