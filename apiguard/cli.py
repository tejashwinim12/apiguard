"""Command-line entry point: python -m apiguard.cli scan examples/vampi.yaml"""
import json
from pathlib import Path

import typer

from apiguard.client import SafeClient
from apiguard.config import ConfigError, load_config
from apiguard.runner import run_access, run_bola
from apiguard.scope import ScopeError

app = typer.Typer(help="APIGuard: API authorization testing.")


@app.callback()
def main():
    """APIGuard"""


@app.command()
def scan(config: Path,
         out: Path = Path("findings.json"),
         dry_run: bool = typer.Option(False, "--dry-run", help="Print requests, send nothing.")):
    """Run the BOLA check for every owner_only rule in CONFIG."""
    try:
        cfg = load_config(config)
        if dry_run:
            cfg.safety.dry_run = True
        client = SafeClient(cfg)
        findings = run_bola(cfg, client) + run_access(cfg, client)
    except (ConfigError, ScopeError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1)

    for f in findings:
                typer.echo(f"[{f.verdict.upper():15}] {f.check:13} {f.endpoint}  as {f.attacker} -> {f.attacker_status}")
    out.write_text(json.dumps([f.model_dump() for f in findings], indent=2), encoding="utf-8")
    typer.echo(f"Saved {len(findings)} results to {out}")


if __name__ == "__main__":
    app()