"""Decide whether a replayed request shows BOLA."""
from typing import Any, Literal

Verdict = Literal["confirmed", "likely", "needs_review", "not_vulnerable"]


def bola_verdict(owner_status: int, owner_body: Any,
                 attacker_status: int, attacker_body: Any,
                 owner_field: str, owner_name: str) -> Verdict:
    # 1. The server blocked the attacker.
    if attacker_status in (401, 403, 404):
        if owner_status == 200:
            return "not_vulnerable"
        return "needs_review"

    # 2. Anything other than two 200s needs a human.
    if attacker_status != 200 or owner_status != 200:
        return "needs_review"

    # 3. The attacker's response says the object belongs to the owner.
    if isinstance(attacker_body, dict) and attacker_body.get(owner_field) == owner_name:
        return "confirmed"

    # 4. The attacker got exactly what the owner got.
    if attacker_body == owner_body:
        return "likely"

    return "needs_review"



def access_verdict(baseline_status: int, baseline_body: Any,
                   attacker_status: int, attacker_body: Any) -> Verdict:
    """For admin-only or login-only endpoints: did the wrong caller get in?"""
    if attacker_status in (401, 403, 404):
        if baseline_status == 200:
            return "not_vulnerable"
        return "needs_review"
    if attacker_status != 200:
        return "needs_review"
    # Same data the authorized user gets = proof.
    if baseline_status == 200 and attacker_body == baseline_body:
        return "confirmed"
    return "likely"