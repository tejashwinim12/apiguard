import httpx
import pytest

from apiguard.client import SafeClient
from apiguard.config import Config
from apiguard.scope import ScopeError


def make_cfg(base_url="http://localhost:5000", dry_run=False):
    return Config.model_validate({
        "target": {"base_url": base_url, "allowed_hosts": ["localhost"]},
        "safety": {"allow_methods": ["GET"], "rate_limit_rps": 50, "dry_run": dry_run},
        "roles": ["user"],
        "identities": {"alice": {"role": "user", "token_env": "APIGUARD_ALICE_TOKEN"}},
    })


def test_sends_bearer_token(monkeypatch):
    monkeypatch.setenv("APIGUARD_ALICE_TOKEN", "abc123")
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"ok": True})

    client = SafeClient(make_cfg(), transport=httpx.MockTransport(handler))
    resp = client.send("GET", "/books/v1", identity="alice")
    assert resp is not None
    assert resp.status_code == 200
    assert seen["auth"] == "Bearer abc123"


def test_no_identity_sends_no_token():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(401)

    client = SafeClient(make_cfg(), transport=httpx.MockTransport(handler))
    client.send("GET", "/books/v1")
    assert seen["auth"] is None


def test_post_is_refused_by_default():
    client = SafeClient(make_cfg(), transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    with pytest.raises(ScopeError):
        client.send("POST", "/books/v1")


def test_out_of_scope_base_url_is_refused():
    client = SafeClient(make_cfg(base_url="http://evil.com"),
                        transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    with pytest.raises(ScopeError):
        client.send("GET", "/books/v1")


def test_redirect_to_other_host_is_refused():
    def handler(request):
        return httpx.Response(302, headers={"location": "http://evil.com/steal"})

    client = SafeClient(make_cfg(), transport=httpx.MockTransport(handler))
    with pytest.raises(ScopeError):
        client.send("GET", "/books/v1")


def test_dry_run_sends_nothing():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200)

    client = SafeClient(make_cfg(dry_run=True), transport=httpx.MockTransport(handler))
    assert client.send("GET", "/books/v1") is None
    assert calls == []