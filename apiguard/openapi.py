"""Turn an OpenAPI 3 file into a simple list of endpoints."""
from pathlib import Path

import yaml
from pydantic import BaseModel

HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


class Endpoint(BaseModel):
    method: str
    path: str
    path_params: list[str] = []
    requires_auth: bool = True


def load_endpoints(spec: dict | str | Path) -> list[Endpoint]:
    if isinstance(spec, dict):
        data: dict = spec
    else:
        data = yaml.safe_load(Path(spec).read_text(encoding="utf-8"))

    global_security = data.get("security", [])
    endpoints = []

    for path, operations in data.get("paths", {}).items():
        for method, op in operations.items():
            if method not in HTTP_METHODS:
                continue

            params = op.get("parameters", [])
            path_params = [p["name"] for p in params if p.get("in") == "path"]

            # An operation's own "security" overrides the global one.
            # An empty list [] means "no login needed".
            security = op.get("security", global_security)
            requires_auth = len(security) > 0

            endpoints.append(Endpoint(
                method=method.upper(),
                path=path,
                path_params=path_params,
                requires_auth=requires_auth,
            ))
    return endpoints