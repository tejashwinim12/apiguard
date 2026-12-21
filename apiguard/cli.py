"""Command-line entry point: python -m apiguard.cli scan examples/vampi.yaml"""
import json
import os
from pathlib import Path

import typer

from apiguard.client import SafeClient
from apiguard.config import ConfigError, load_config
from apiguard.report import redact, render_markdown
from apiguard.runner import run_access, run_bola
from apiguard.scope import ScopeError

app = typer.Typer(help="APIGuard: API authorization testing.")


@app.callback()
def main():
    """APIGuard"""


@app.command()
def scan(config: Path,
         out: Path = Path("findings.json"),
         report: Path = Path("report.md"),
         dry_run: bool = typer.Option(False, "--dry-run", help="Print requests, send nothing.")):
    """Run BOLA, BFLA and missing-auth checks for the rules in CONFIG."""
    try:
        cfg = load_config(config)
        if dry_run:
            cfg.safety.dry_run = True
        client = SafeClient(cfg)
        findings = run_bola(cfg, client) + run_access(cfg, client)
    except (ConfigError, ScopeError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1)

    # Never write a token or a secret to disk.
    tokens = [os.environ.get(i.token_env, "") for i in cfg.identities.values() if i.token_env]
    for f in findings:
        f.attacker_body_preview = redact(f.attacker_body_preview, tokens)

    for f in findings:
        typer.echo(f"[{f.verdict.upper():15}] {f.check:13} {f.endpoint}  as {f.attacker} -> {f.attacker_status}")
    out.write_text(json.dumps([f.model_dump() for f in findings], indent=2), encoding="utf-8")
    report.write_text(render_markdown(findings, cfg.target.base_url), encoding="utf-8")
    typer.echo(f"Saved {len(findings)} results to {out} and the report to {report}")


if __name__ == "__main__":
    app()