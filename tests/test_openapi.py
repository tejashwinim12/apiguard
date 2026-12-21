from apiguard.openapi import load_endpoints

MINI = {
    "openapi": "3.0.0",
    "security": [{"bearerAuth": []}],
    "paths": {
        "/books/v1/{book_title}": {
            "get": {"parameters": [{"name": "book_title", "in": "path"}]},
        },
        "/users/v1/login": {"post": {"security": []}},
    },
}


def test_parses_methods_and_paths():
    eps = load_endpoints(MINI)
    keys = {(e.method, e.path) for e in eps}
    assert keys == {("GET", "/books/v1/{book_title}"), ("POST", "/users/v1/login")}


def test_path_params_and_auth():
    eps = {(e.method, e.path): e for e in load_endpoints(MINI)}
    book = eps[("GET", "/books/v1/{book_title}")]
    assert book.path_params == ["book_title"]
    assert book.requires_auth is True
    assert eps[("POST", "/users/v1/login")].requires_auth is False


def test_real_vampi_spec_loads():
    eps = load_endpoints("specs/vampi.yml")
    assert any(e.path == "/books/v1/{book_title}" and e.method == "GET" for e in eps)