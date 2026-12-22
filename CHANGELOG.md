# Changelog

## Unreleased

- An answer with a status of 400 or more is now read as an answer. Before, a 429 went unseen, so an API with a rate limit was reported as having none, and an API whose root answers 404 could not be tested at all.
- The HTML report has a new layout, and everything that comes back from the API is escaped before it goes into the page.
- The documentation now says what the code does: the SSRF test sends three loopback addresses and not cloud metadata addresses, and the check for extra fields in a request is not reached from the command line.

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
