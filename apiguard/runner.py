"""Replay owner_only requests as other users and decide BOLA verdicts."""
import re
from typing import Any

from pydantic import BaseModel

from apiguard.client import SafeClient
from apiguard.config import Config
from apiguard.detect import bola_verdict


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
                attackers = [name for name in cfg.identities if name != owner] + [None]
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