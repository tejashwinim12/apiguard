\# Finding: BOLA in VAmPI GET /books/v1/{book\_title}

\- OWASP: API1:2023 Broken Object Level Authorization

\- CWE: CWE-639 Authorization Bypass Through User-Controlled Key

\- Steps: alice creates alice-book; bob requests GET /books/v1/alice-book with his own token

\- Evidence: 200, body has "owner": "alice" and alice's secret

\- Controls: no token -> 401, fake token -> 401 (authentication works, authorization doesn't)

\- Impact: any logged-in user can read any other user's secrets

\- Fix: on the server, return 403 if book.owner != current\_user

\- Note: tokens expire after 60 seconds

