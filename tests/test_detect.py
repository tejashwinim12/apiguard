from apiguard.detect import bola_verdict

ALICE_BOOK = {"book_title": "alice-book", "owner": "alice", "secret": "s3cr3t"}


def v(status, body, owner_body=ALICE_BOOK):
    return bola_verdict(200, owner_body, status, body, owner_field="owner", owner_name="alice")


def test_confirmed_when_owner_field_matches():
    assert v(200, ALICE_BOOK) == "confirmed"

def test_blocked_is_not_vulnerable():
    assert v(401, {"error": "unauthorized"}) == "not_vulnerable"
    assert v(403, {}) == "not_vulnerable"
    assert v(404, {}) == "not_vulnerable"

def test_same_body_without_owner_field_is_likely():
    body = {"book_title": "alice-book", "secret": "s3cr3t"}
    assert v(200, body, owner_body=body) == "likely"

def test_200_with_different_data_needs_review():
    assert v(200, {"book_title": "bob-book", "owner": "bob"}) == "needs_review"

def test_server_error_needs_review():
    assert v(500, {}) == "needs_review"