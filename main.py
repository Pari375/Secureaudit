from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.audit_registry import AUDITS
from core.engine import AuditEngine
from reports.html_report import generate_html_report
from reports.json_report import generate_json_report


console = Console()


def banner():
    """Display the SecureAudit banner."""

    console.print(
        Panel.fit(
            "[bold cyan]SecureAudit v1.0[/bold cyan]\n"
            "Linux Security Compliance Auditor",
            border_style="green",
        )
    )


def display_result(result):
    """Display the result of a single audit."""

    table = Table(title=result.name)

    table.add_column("Property", style="cyan")
    table.add_column("Value", style="green")

    for key, value in result.details.items():
        table.add_row(key, str(value))

    console.print(table)

    if result.findings:
        console.print("[bold yellow]Findings[/bold yellow]")
        for finding in result.findings:
            console.print(f" • {finding}")

    console.print(
        f"\nRecommendation: [green]{result.recommendation}[/green]\n"
    )


def summary(engine):
    """Display the overall audit summary."""

    console.rule("[bold blue]Audit Summary")

    console.print(f"[green]Passed[/green]   : {engine.passed()}")
    console.print(f"[yellow]Warnings[/yellow] : {engine.warnings()}")
    console.print(f"[red]Failed[/red]   : {engine.failed()}")


def main():
    """Run all registered audits."""

    banner()

    console.print("[bold]Running Security Checks...[/bold]\n")

    engine = AuditEngine()

    # Execute every registered audit
    for audit in AUDITS:
        result = audit().run()
        engine.add_result(result)
        display_result(result)

    summary(engine)
    generate_html_report(engine)
    generate_json_report(engine)

    console.print("[bold green]Reports generated successfully![/bold green]")
    console.print("HTML : output/audit_report.html")
    console.print("JSON : output/audit_report.json")

if __name__ == "__main__":
    main()
