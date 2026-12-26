# Security Policy

## Scope & Privacy Model
- Breach-Radar **never** downloads, stores, or processes leaked personal data. It only reads public breach metadata (`haveibeenpwned.com/api/v3/breaches`), active threat feeds (Ransomware.live, CISA KEV, FIRST EPSS, INCIBE-CERT), and k-Anonymity SHA-1 prefixes (`api.pwnedpasswords.com/range/<5-hex>`).
- Plaintext passwords never leave the browser. Only the first 5 uppercase hex characters of a SHA-1 hash are sent to the local proxy endpoint `/api/password-prefix/:prefix`.
- By default, the local server binds exclusively to `127.0.0.1`.
- All rendered HTML uses strict DOM escaping (`escapeHtml` / `textContent`), strict CSP headers, and CSV formula injection protection.

## Reporting a Vulnerability
Please report security issues privately before opening a public issue.
