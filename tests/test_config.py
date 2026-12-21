import pytest
from apiguard.config import ConfigError, load_config

EXAMPLE = "examples/vampi.yaml"


def test_example_config_loads():
    cfg = load_config(EXAMPLE)
    assert cfg.target.allowed_hosts == ["localhost", "127.0.0.1"]
    assert cfg.identities["alice"].role == "user"
    assert cfg.safety.allow_methods == ["GET"]


def test_unknown_role_is_rejected(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "target: {base_url: http://localhost:5000, allowed_hosts: [localhost]}\n"
        "roles: [user]\n"
        "identities: {eve: {role: superadmin}}\n"
    )
    with pytest.raises(ConfigError):
        load_config(bad)


def test_token_is_read_from_env(monkeypatch):
    monkeypatch.setenv("APIGUARD_ALICE_TOKEN", "secret-value")
    cfg = load_config(EXAMPLE)
    assert cfg.identities["alice"].get_token() == "secret-value"


def test_missing_token_env_raises(monkeypatch):
    monkeypatch.delenv("APIGUARD_BOB_TOKEN", raising=False)
    cfg = load_config(EXAMPLE)
    with pytest.raises(ConfigError):
        cfg.identities["bob"].get_token()