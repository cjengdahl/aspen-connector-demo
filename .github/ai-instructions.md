# AI Coding Instructions

Aspen Guardian keeps this file updated based on scan findings.

## SQL

- Never interpolate or concatenate untrusted input, including HTTP parameters, into SQL. Use parameterized queries for values and allowlists for dynamic identifiers.