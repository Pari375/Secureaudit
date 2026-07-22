from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from checks.system import check_system

console = Console()


def show_banner():
    console.print(
        Panel.fit(
            "[bold cyan]SecureAudit v1.0[/bold cyan]\n"
            "Linux Security Compliance Auditor",
            border_style="green",
        )
    )


def display_system(result):

    table = Table(title=result["name"])

    table.add_column("Property", style="cyan")
    table.add_column("Value", style="green")

    for key, value in result["details"].items():
        table.add_row(key, str(value))

    console.print(table)


def main():

    show_banner()

    console.print("[bold yellow]Running Security Checks...[/bold yellow]\n")

    system = check_system()

    display_system(system)

    console.print("\n[bold green]✔ Audit Completed[/bold green]")


if __name__ == "__main__":
    main()
