# APIGuard

A Python CLI that finds **broken authorization in REST APIs**. It replays the same request as different users, with a lower role, with no token and with a fake token, then compares the responses against an expected access policy.

## What it detects (OWASP API Security Top 10, 2023)
| Check | OWASP | CWE |
|---|---|---|
| User A reads user B's object | API1 BOLA | CWE-639 |
| Normal user calls an admin function | API5 BFLA | CWE-285 |
| Endpoint works with no or a fake token | API2 Broken Authentication | CWE-306 |

## How it works
1. Load a YAML config: target, allowed hosts, users, roles, the objects each user owns, and access rules.
2. Send a **baseline** request as the authorized user.
3. Replay it as another user, a lower role, no token and a fake token.
4. Compare the **response body**, not just the status code. A 200 alone is not proof.
5. Give each result a confidence level: `confirmed`, `likely`, `needs_review` or `not_vulnerable`.
6. Write `findings.json` and a Markdown report with OWASP, CWE, impact, fix and **redacted** evidence.

## Safety by design
- **Host allowlist:** an exact hostname match, which blocks `localhost.evil.com`, `localhost@evil.com` and off-scope redirects.
- **GET only by default.** Other methods must be allowed explicitly in the config.
- **Rate limiting** and a `--dry-run` mode.
- **Tokens come from environment variables**, never from files, and are redacted from all output, along with JWTs and passwords.

## Quick start
```
pip install -r requirements.txt
$env:APIGUARD_ALICE_TOKEN = "..."   # one per identity in the config
python -m apiguard.cli scan examples/vampi.yaml --dry-run
python -m apiguard.cli scan examples/vampi.yaml
```

## Results on VAmPI (local lab)
| Check | Endpoint | Result |
|---|---|---|
| BOLA | `GET /books/v1/{book_title}` (bob → alice's book, alice → bob's) | 2 confirmed |
| BFLA | `GET /users/v1/_debug` as normal users | 2 confirmed |
| Missing auth | `GET /users/v1/_debug` with no token and a fake token | 2 confirmed |
| Control | Books endpoint with no token | Correctly blocked (401), not reported |

The BOLA finding matches the one I found manually in Burp Suite: **0 false positives** on this target. The root cause of the `_debug` findings is missing authentication, so the BFLA findings follow from it.

Tests use a fake **vulnerable** server and a fake **fixed** server, which proves the tool reports nothing when access control works.

## Comparison with Burp Autorize (VAmPI, local lab)
| Check | APIGuard | Autorize |
|---|---|---|
| Bob reads Alice's book | Confirmed | Bypassed |
| Alice's book with no token | Not vulnerable | Enforced |
| `_debug` as a normal user | Confirmed | Bypassed |
| `_debug` with no token | Confirmed | Bypassed |
| `_debug` with a fake token | Confirmed | Not tested |
| Public book list `GET /books/v1` | Not tested (no rule for it) | Bypassed (false positive) |

Both tools found the same two vulnerable endpoints. Autorize needs less setup and tests any request sent through Burp, but a person must judge which results are real bugs. APIGuard checks written access rules, but it only tests endpoints listed in its config. This is a small test on one practice API, so it does not show that either tool is better overall.

## Limitations (honest)
- Tested only on VAmPI so far. crAPI is next.
- Endpoints with more than one path parameter are skipped.
- Only GET requests are tested, so write-based BOLA (PUT or DELETE on someone else's object) isn't checked.
- `likely` and `needs_review` still need a human to confirm.
- Tokens must be refreshed by hand (VAmPI tokens expire after 60 seconds).
- Not a full OWASP API Top 10 scanner, by design.

## Roadmap
- Benchmark against crAPI and the Burp Autorize extension (true positives, false positives and missed bugs)
- HTML report
- Automatic login and token refresh
- Burp extension or GraphQL support

## Tech
Python 3.11+, httpx, Pydantic, PyYAML, Typer, pytest, Docker and GitHub Actions.

## Legal
Only use this against systems you own or have written permission to test.

## Results on crAPI (local lab)
Target: OWASP crAPI, vehicle location endpoint `GET /identity/api/v2/vehicle/{carId}/location`.

| Finding | Manual (Burp Repeater) | APIGuard |
|---|---|---|
| Bob reads Alice's car location + email | Confirmed (200, fullName: Alice) | Confirmed |
| Alice reads Bob's car location | Confirmed (200) | Confirmed |
| Car location with no token | Blocked (401) | Not vulnerable |

A normal user can read any other user's live GPS location and email by swapping the car's UUID while keeping their own token (OWASP API1: BOLA). The UUID is not a secret — crAPI's community features can leak it. APIGuard flags the same two cases from its access rules, and correctly marks the anonymous request as safe.