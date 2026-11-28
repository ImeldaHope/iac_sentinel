"""Command-line entry point."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from . import __version__
from .explain import DEFAULT_LIMIT, DEFAULT_MODEL, DEFAULT_URL, OllamaClient, explain_findings
from .render import render_terminal
from .scanner import scan

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Scan Terraform and Dockerfiles for misconfigurations.")


@app.callback()
def main() -> None:
    """IaC Sentinel: rules find, the model explains, code verifies."""


@app.command("scan")
def scan_command(
    path: Path = typer.Argument(..., exists=True, help="File or directory to scan."),
    no_explain: bool = typer.Option(False, "--no-explain",
                                    help="Rules only, instant, no model."),
    explain_all: bool = typer.Option(
        False, "--explain-all",
        help=f"Explain every finding, not only the top {DEFAULT_LIMIT} by severity."),
    model: str = typer.Option(DEFAULT_MODEL, "--model", help="Ollama model to use."),
    ollama_url: str = typer.Option(DEFAULT_URL, "--ollama-url", help="Ollama server URL."),
) -> None:
    """Scan PATH and print findings."""
    result, parsed, ctx = scan(path)
    if not no_explain and result.findings:
        client = OllamaClient(url=ollama_url, model=model)
        explain_findings(result, parsed, ctx, client, None if explain_all else DEFAULT_LIMIT)
    render_terminal(Console(soft_wrap=True, highlight=False), result)


@app.command("version")
def version() -> None:
    """Print the version."""
    typer.echo(__version__)
