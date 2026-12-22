# Changelog

## Unreleased

- A run only reads now. The POST, PUT, PATCH and DELETE requests of API4, API5 and API10 are sent with `--write` alone, and the report says which of the two it was.
- An answer with a status of 400 or more is now read as an answer. Before, a 429 went unseen, so an API with a rate limit was reported as having none, and an API whose root answers 404 could not be tested at all.
- The HTML report has a new layout, and everything that comes back from the API is escaped before it goes into the page.
- The SQL strings with `DROP TABLE` and with an `OR` that is always true are gone. Inside a DELETE such an `OR` removes every row.
- API7 and API10 read an answer with more care, so the score of an API can rise without a change in it. A word the answer always holds no longer counts, nor does a string that is only repeated, nor a tag that is encoded or comes back in JSON.
- What never ran is taken out: the check for extra fields in a request, which the command line could not reach, and four cloud metadata addresses, which were never sent. The CORS test sends `https://example.com` as its origin.

## [1.0.0] - 2026-03-09

### Added
- 10 OWASP API Security Top 10 (2023) test modules
- API1: BOLA/IDOR testing (numeric, UUID, ObjectID)
- API2: Broken authentication (weak creds, missing auth)
- API3: Mass assignment, sensitive field exposure
- API4: Rate limiting, payload size, pagination abuse
- API5: Admin endpoint discovery, HTTP method tampering
- API6: Sensitive business flow detection
- API7: SSRF testing (AWS/GCP/Azure IMDS, localhost)
- API8: CORS, security headers, server disclosure, verbose errors
- API9: Endpoint inventory (50+ discovery paths)
- API10: Injection (SQL, NoSQL, XSS, SSTI, command, path traversal)
- JSON and HTML report generation with security scoring
- Custom header and endpoint support
- Concurrent endpoint discovery
- Session management with retry logic
