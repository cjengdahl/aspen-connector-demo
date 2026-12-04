# AI Coding Instructions

## Preserved obligations
No security-specific guidance yet. Aspen Guardian keeps this file updated based on scan findings.

## Security rules (added to address scan findings)
- Do not construct SQL statements by concatenating untrusted input; use parameterized queries or ORM bound parameters instead.
- Do not render untrusted input into HTML or JavaScript without context-aware escaping or using auto-escaping templates.
- Do not commit hardcoded credentials or secrets into source; use secret stores or environment/config injection and rotate keys.

## Scope and intent
These rules apply to repository code, configuration files, and CI/CD artifacts that affect runtime behavior. They are policy constraints — use the required safe alternative whenever the prohibited unsafe operation would cross a trust boundary.