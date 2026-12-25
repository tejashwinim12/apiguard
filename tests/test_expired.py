"""If the owner's own request fails, a blocked attacker proves nothing."""
import pytest

from apiguard.detect import access_verdict, bola_verdict

EXPIRED = {"message": "Signature expired. Please log in again."}


@pytest.mark.parametrize("blocked", [401, 403, 404])
def test_bola_failed_baseline_needs_review(blocked):
    assert bola_verdict(401, EXPIRED, blocked, EXPIRED, "owner", "alice") == "needs_review"


@pytest.mark.parametrize("blocked", [401, 403, 404])
def test_access_failed_baseline_needs_review(blocked):
    assert access_verdict(401, EXPIRED, blocked, EXPIRED) == "needs_review"


def test_blocked_attacker_with_working_owner_is_still_safe():
    assert bola_verdict(200, {"owner": "alice"}, 401, EXPIRED, "owner", "alice") == "not_vulnerable"
    assert access_verdict(200, {"users": []}, 401, EXPIRED) == "not_vulnerable"