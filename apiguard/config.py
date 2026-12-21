"""Load and validate the APIGuard YAML config."""
import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, model_validator


class ConfigError(Exception):
    """Raised when the config is invalid or a token is missing."""


class Target(BaseModel):
    base_url: str
    allowed_hosts: list[str] = Field(min_length=1)
    openapi: str | None = None


class Safety(BaseModel):
    allow_methods: list[str] = ["GET"]
    rate_limit_rps: float = Field(default=5, gt=0, le=50)
    dry_run: bool = False


class Identity(BaseModel):
    role: str
    token_env: str | None = None  # None means "no token" (anonymous)
    owns: dict[str, list[str]] = {}

    def get_token(self) -> str | None:
        """Read the token from an environment variable, never from the file."""
        if self.token_env is None:
            return None
        value = os.environ.get(self.token_env)
        if not value:
            raise ConfigError(f"Environment variable {self.token_env} is not set")
        return value


class Rule(BaseModel):
    endpoint: str  # for example "GET /books/v1/{book_title}"
    access: Literal["owner_only", "roles", "authenticated", "public"]
    owner_field: str | None = None
    allowed_roles: list[str] = []


class Config(BaseModel):
    target: Target
    safety: Safety = Safety()
    roles: list[str]
    identities: dict[str, Identity]
    rules: list[Rule] = []

    @model_validator(mode="after")
    def check_roles_exist(self):
        for name, identity in self.identities.items():
            if identity.role not in self.roles:
                raise ValueError(f"Identity '{name}' has unknown role '{identity.role}'")
        return self


def load_config(path: str | Path) -> Config:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return Config.model_validate(data)
    except Exception as exc:
        raise ConfigError(f"Invalid config {path}: {exc}") from exc