import httpx

from apiguard.client import SafeClient
from apiguard.config import Config
from apiguard.detect import access_verdict
from apiguard.runner import run_access

DEBUG_DATA = {"users": [{"username": "admin", "password": "pass1"}]}


def make_cfg():
    return Config.model_validate({
        "target": {"base_url": "http://localhost:5000", "allowed_hosts": ["localhost"]},
        "safety": {"rate_limit_rps": 50},
        "roles": ["user", "admin"],
        "identities": {
            "bob": {"role": "user", "token_env": "T_BOB"},
            "admin": {"role": "admin", "token_env": "T_ADMIN"},
        },
        "rules": [{"endpoint": "GET /users/v1/_debug", "access": "roles", "allowed_roles": ["admin"]}],
    })


def scan(handler, monkeypatch):
    monkeypatch.setenv("T_BOB", "tok-bob")
    monkeypatch.setenv("T_ADMIN", "tok-admin")
    cfg = make_cfg()
    return {f.attacker: f for f in run_access(cfg, SafeClient(cfg, transport=httpx.MockTransport(handler)))}


def test_open_admin_endpoint_is_flagged(monkeypatch):
    found = scan(lambda r: httpx.Response(200, json=DEBUG_DATA), monkeypatch)
    assert found["bob"].check == "BFLA"
    assert found["bob"].verdict == "confirmed"
    assert found["anonymous"].verdict == "confirmed"
    assert found["fake-token"].verdict == "confirmed"


def test_protected_admin_endpoint_is_clean(monkeypatch):
    def handler(request):
        auth = request.headers.get("authorization")
        if auth == "Bearer tok-admin":
            return httpx.Response(200, json=DEBUG_DATA)
        if auth == "Bearer tok-bob":
            return httpx.Response(403)
        return httpx.Response(401)

    found = scan(handler, monkeypatch)
    assert {f.verdict for f in found.values()} == {"not_vulnerable"}
    assert set(found) == {"bob", "anonymous", "fake-token"}


def test_access_verdict_200_with_different_data_is_likely():
    assert access_verdict(200, {"a": 1}, 200, {"b": 2}) == "likely"