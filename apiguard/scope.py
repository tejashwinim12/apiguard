from urllib.parse import urlsplit


class ScopeError(Exception):
    """Raised when a URL is outside the allowed hosts."""


def is_in_scope(url: str, allowed_hosts: list[str]) -> bool:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return False
    allowed = [h.lower() for h in allowed_hosts]
    return parts.hostname in allowed



def check_scope(url: str, allowed_hosts: list[str]) -> None:
    if not is_in_scope(url, allowed_hosts):
        raise ScopeError(f"Refusing out-of-scope URL: {url}")
