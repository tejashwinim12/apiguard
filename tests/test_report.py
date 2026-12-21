from apiguard.report import redact, render_markdown
from apiguard.runner import Finding

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.abc123"


def make(verdict="confirmed", preview='{"owner": "alice", "secret": "s3cr3t"}'):
    return Finding(endpoint="GET /books/v1/{book_title}", path="/books/v1/alice-book",
                   owner="alice", attacker="bob", owner_status=200, attacker_status=200,
                   verdict=verdict, attacker_body_preview=preview)


def test_redacts_jwt_password_and_known_token():
    text = f'token {JWT} {{"password": "pass1"}} raw-secret-token'
    out = redact(text, ["raw-secret-token"])
    assert JWT not in out
    assert "pass1" not in out
    assert "raw-secret-token" not in out


def test_report_has_owasp_cwe_and_fix():
    md = render_markdown([make()], "http://localhost:5000")
    assert "API1:2023" in md
    assert "CWE-639" in md
    assert "**Fix:**" in md


def test_not_vulnerable_goes_to_passed_section():
    md = render_markdown([make(verdict="not_vulnerable")], "http://localhost:5000")
    assert "## Checks that passed" in md
    assert "## 1." not in md