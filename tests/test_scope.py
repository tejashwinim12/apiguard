import pytest
from apiguard.scope import is_in_scope, ScopeError, check_scope

ALLOWED = ["localhost", "127.0.0.1"]

@pytest.mark.parametrize("url", [
    "http://localhost:5000/books/v1",
    "http://127.0.0.1:5000/users/v1",
    "http://LOCALHOST:5000/x",
])
def test_allowed(url):
    assert is_in_scope(url, ALLOWED)

@pytest.mark.parametrize("url", [
    "http://evil.com/books/v1",
    "http://localhost.evil.com/books/v1",
    "http://evil.com/?next=localhost",
    "http://localhost@evil.com/",
    "ftp://localhost/file",
    "not a url",
])
def test_refused(url):
    assert not is_in_scope(url, ALLOWED)

def test_check_scope_raises():
    with pytest.raises(ScopeError):
        check_scope("http://evil.com/", ALLOWED)