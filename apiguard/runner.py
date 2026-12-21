"""Replay requests as the wrong users and decide verdicts."""
import re
from typing import Any

from pydantic import BaseModel

from apiguard.client import SafeClient
from apiguard.config import Config
from apiguard.detect import access_verdict, bola_verdict

FAKE_TOKEN = "apiguard.invalid.token"


class Finding(BaseModel):
    check: str = "BOLA"
    endpoint: str
    path: str
    owner: str
    attacker: str
    owner_status: int
    attacker_status: int
    verdict: str
    attacker_body_preview: str


def _body(resp) -> Any:
    try:
        return resp.json()
    except ValueError:
        return resp.text


def run_bola(cfg: Config, client: SafeClient) -> list[Finding]:
    findings = []
    for rule in cfg.rules:
        if rule.access != "owner_only" or not rule.owner_field:
            continue
        method, template = rule.endpoint.split(" ", 1)
        params = re.findall(r"{(\w+)}", template)
        if len(params) != 1:
            continue  # v1 supports one path parameter per endpoint
        param = params[0]

        for owner, identity in cfg.identities.items():
            for obj in identity.owns.get(param, []):
                path = template.replace("{" + param + "}", obj)
                baseline = client.send(method, path, identity=owner)
                # Roles in allowed_roles (e.g. admin) may read anyone's object.
                attackers = [n for n, i in cfg.identities.items()
                             if n != owner and i.role not in rule.allowed_roles] + [None]
                for attacker in attackers:
                    resp = client.send(method, path, identity=attacker)
                    if baseline is None or resp is None:
                        continue  # dry-run
                    verdict = bola_verdict(
                        baseline.status_code, _body(baseline),
                        resp.status_code, _body(resp),
                        rule.owner_field, owner,
                    )
                    findings.append(Finding(
                        endpoint=rule.endpoint, path=path, owner=owner,
                        attacker=attacker or "anonymous",
                        owner_status=baseline.status_code,
                        attacker_status=resp.status_code,
                        verdict=verdict,
                        attacker_body_preview=resp.text[:200],
                    ))
    return findings


def run_access(cfg: Config, client: SafeClient) -> list[Finding]:
    """BFLA (wrong role) and missing-auth (no token / fake token) checks."""
    findings = []
    for rule in cfg.rules:
        if rule.access not in ("roles", "authenticated"):
            continue
        method, path = rule.endpoint.split(" ", 1)
        if "{" in path:
            continue  # v1: only endpoints without path parameters

        if rule.access == "roles":
            allowed = [n for n, i in cfg.identities.items() if i.role in rule.allowed_roles]
            wrong_role = [n for n, i in cfg.identities.items() if i.role not in rule.allowed_roles]
        else:
            allowed = list(cfg.identities)
            wrong_role = []

        baseline = client.send(method, path, identity=allowed[0]) if allowed else None

        cases = [(name, "BFLA", {"identity": name}) for name in wrong_role]
        cases += [("anonymous", "MISSING_AUTH", {}),
                  ("fake-token", "MISSING_AUTH", {"raw_token": FAKE_TOKEN})]

        for label, check, kwargs in cases:
            resp = client.send(method, path, **kwargs)
            if resp is None:
                continue  # dry-run
            b_status = baseline.status_code if baseline is not None else 0
            b_body = _body(baseline) if baseline is not None else None
            findings.append(Finding(
                check=check, endpoint=rule.endpoint, path=path,
                owner=allowed[0] if allowed else "-",
                attacker=label,
                owner_status=b_status,
                attacker_status=resp.status_code,
                verdict=access_verdict(b_status, b_body, resp.status_code, _body(resp)),
                attacker_body_preview=resp.text[:200],
            ))
    return findings