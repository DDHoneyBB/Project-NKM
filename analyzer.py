"""
analyzer.py — Analiza los puertos abiertos y muestra un reporte de riesgos.

Uso básico:
    from analyzer import Analyzer
    analyzer = Analyzer(open_ports)
    analyzer.show_table()
    summary = analyzer.get_summary()
"""

from rich.console import Console
from rich.table import Table
from rich import box

console = Console()

# Colores por nivel de riesgo para la tabla
RISK_COLORS = {
    "ALTO":  "red",
    "MEDIO": "yellow",
    "BAJO":  "green",
    "INFO":  "cyan",
}


class Analyzer:
    """
    Analiza una lista de puertos abiertos y genera reportes de riesgo.

    Args:
        open_ports (list[dict]): Lista de puertos devuelta por PortScanner.run().

    Ejemplo:
        analyzer = Analyzer(open_ports)
        analyzer.show_table()
    """

    def __init__(self, open_ports: list[dict]):
        self.open_ports = open_ports

    def show_table(self) -> None:
        """
        Muestra una tabla formateada con los puertos abiertos y su nivel de riesgo.
        Usa la librería rich para dar color según el nivel de riesgo.
        """
        if not self.open_ports:
            console.print("[yellow]No se encontraron puertos abiertos.[/yellow]")
            return

        table = Table(
            title="Puertos Abiertos — Análisis de Riesgo",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold magenta",
        )

        table.add_column("Puerto",   style="bold", justify="right", width=8)
        table.add_column("Servicio", width=14)
        table.add_column("Riesgo",   width=8)
        table.add_column("Descripción")

        for entry in self.open_ports:
            risk = entry["risk"]
            color = RISK_COLORS.get(risk, "white")
            table.add_row(
                str(entry["port"]),
                entry["service"],
                f"[{color}]{risk}[/{color}]",
                entry["note"],
            )

        console.print(table)

    def get_summary(self) -> dict:
        """
        Genera un resumen contando puertos por nivel de riesgo.

        Returns:
            dict: Diccionario con conteos por nivel.
                  Ejemplo: {"ALTO": 2, "MEDIO": 1, "BAJO": 3, "INFO": 0}
        """
        summary = {"ALTO": 0, "MEDIO": 0, "BAJO": 0, "INFO": 0}
        for entry in self.open_ports:
            level = entry.get("risk", "INFO")
            summary[level] = summary.get(level, 0) + 1
        return summary

    def print_summary(self) -> None:
        """
        Imprime el resumen de riesgos en consola con colores.
        """
        summary = self.get_summary()
        console.print("\n[bold]Resumen de riesgos:[/bold]")
        for level, count in summary.items():
            color = RISK_COLORS.get(level, "white")
            if count > 0:
                console.print(f"  [{color}]{level}[/{color}]: {count} puerto(s)")