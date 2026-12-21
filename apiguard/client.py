"""The only way APIGuard sends HTTP requests. Every safety rule lives here."""
import time

import httpx

from apiguard.config import Config
from apiguard.scope import ScopeError, check_scope


class SafeClient:
    def __init__(self, cfg: Config, transport: httpx.BaseTransport | None = None):
        self.cfg = cfg
        self.allowed_methods = {m.upper() for m in cfg.safety.allow_methods}
        self.min_interval = 1 / cfg.safety.rate_limit_rps
        self._last_sent = 0.0
        # follow_redirects=False: we check every redirect ourselves.
        self.http = httpx.Client(follow_redirects=False, timeout=10, transport=transport)

    def send(self, method: str, path: str, identity: str | None = None) -> httpx.Response | None:
        """Send one request as `identity` (None = no token). Returns None in dry-run."""
        method = method.upper()
        if method not in self.allowed_methods:
            raise ScopeError(f"Method {method} is not allowed. Add it to safety.allow_methods.")

        url = self.cfg.target.base_url.rstrip("/") + path
        check_scope(url, self.cfg.target.allowed_hosts)

        headers = {}
        if identity is not None:
            token = self.cfg.identities[identity].get_token()
            if token:
                headers["Authorization"] = f"Bearer {token}"

        if self.cfg.safety.dry_run:
            print(f"[dry-run] {method} {url} as {identity or 'anonymous'}")
            return None

        # Rate limit: wait until enough time has passed since the last request.
        wait = self.min_interval - (time.monotonic() - self._last_sent)
        if wait > 0:
            time.sleep(wait)
        self._last_sent = time.monotonic()

        response = self.http.request(method, url, headers=headers)

        if response.is_redirect:
            target = str(response.url.join(response.headers.get("location", "")))
            check_scope(target, self.cfg.target.allowed_hosts)
        return response