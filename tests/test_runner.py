import httpx

from apiguard.client import SafeClient
from apiguard.config import Config
from apiguard.runner import run_bola

TOKENS = {"Bearer tok-alice": "alice", "Bearer tok-bob": "bob"}


def make_cfg():
    return Config.model_validate({
        "target": {"base_url": "http://localhost:5000", "allowed_hosts": ["localhost"]},
        "safety": {"rate_limit_rps": 50},
        "roles": ["user"],
        "identities": {
            "alice": {"role": "user", "token_env": "T_ALICE", "owns": {"book_title": ["alice-book"]}},
            "bob": {"role": "user", "token_env": "T_BOB", "owns": {"book_title": ["bob-book"]}},
        },
        "rules": [{"endpoint": "GET /books/v1/{book_title}", "access": "owner_only", "owner_field": "owner"}],
    })


def book(request):
    title = request.url.path.rsplit("/", 1)[-1]
    return {"book_title": title, "owner": title.split("-")[0], "secret": "x"}


def vulnerable(request):
    if request.headers.get("authorization") not in TOKENS:
        return httpx.Response(401)
    return httpx.Response(200, json=book(request))


def fixed(request):
    user = TOKENS.get(request.headers.get("authorization", ""))
    if user is None:
        return httpx.Response(401)
    data = book(request)
    if data["owner"] != user:
        return httpx.Response(403)
    return httpx.Response(200, json=data)


def scan(handler, monkeypatch):
    monkeypatch.setenv("T_ALICE", "tok-alice")
    monkeypatch.setenv("T_BOB", "tok-bob")
    cfg = make_cfg()
    return run_bola(cfg, SafeClient(cfg, transport=httpx.MockTransport(handler)))


def test_vulnerable_server_is_confirmed(monkeypatch):
    findings = scan(vulnerable, monkeypatch)
    confirmed = {(f.attacker, f.path) for f in findings if f.verdict == "confirmed"}
    assert confirmed == {("bob", "/books/v1/alice-book"), ("alice", "/books/v1/bob-book")}


def test_fixed_server_has_no_findings(monkeypatch):
    findings = scan(fixed, monkeypatch)
    assert all(f.verdict == "not_vulnerable" for f in findings)
    assert len(findings) == 4