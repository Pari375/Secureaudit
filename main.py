from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from checks.system import check_system
from checks.firewall import check_firewall
from core.engine import AuditEngine

console = Console()


def banner():
    console.print(
        Panel.fit(
            "[bold cyan]SecureAudit v1.0[/bold cyan]\n"
            "Linux Security Compliance Auditor",
            border_style="green",
        )
    )


def display_result(result):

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

    console.rule("[bold blue]Audit Summary")

    console.print(f"[green]Passed[/green]   : {engine.passed()}")
    console.print(f"[yellow]Warnings[/yellow] : {engine.warnings()}")
    console.print(f"[red]Failed[/red]   : {engine.failed()}")


def main():

    banner()

    console.print("[bold]Running Security Checks...[/bold]\n")

    engine = AuditEngine()

    system = check_system()
    firewall = check_firewall()

    engine.add_result(system)
    engine.add_result(firewall)

    display_result(system)
    display_result(firewall)

    summary(engine)


if __name__ == "__main__":
    main()
