"""
main.py — Punto de entrada del escáner de red.

Uso:
    python main.py

    # O con argumentos directos:
    python main.py --host 192.168.1.1 --ports 1-1024 --threads 200
"""

import argparse
from scanner import PortScanner
from analyzer import Analyzer
from report import ReportGenerator
from rich.console import Console
from rich.panel import Panel

console = Console()


def parse_args():
    """
    Define y parsea los argumentos de línea de comandos.

    Returns:
        argparse.Namespace: Argumentos parseados.
    """
    parser = argparse.ArgumentParser(
        description="Escáner de puertos con análisis de riesgos",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "--host", "-H",
        type=str,
        help="IP o dominio a escanear (ej: 192.168.1.1)",
    )
    parser.add_argument(
        "--ports", "-p",
        type=str,
        default="1-1024",
        help="Rango de puertos. Ej: 1-1024 o 80-443 (default: 1-1024)",
    )
    parser.add_argument(
        "--threads", "-t",
        type=int,
        default=100,
        help="Cantidad de hilos paralelos (default: 100)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="Timeout por puerto en segundos (default: 0.5)",
    )
    parser.add_argument(
        "--no-json",
        action="store_true",
        help="No generar reporte JSON",
    )
    parser.add_argument(
        "--no-html",
        action="store_true",
        help="No generar reporte HTML",
    )
    parser.add_argument(
        "--no-db",
        action="store_true",
        help="No guardar en base de datos SQLite",
    )
    return parser.parse_args()


def main():
    console.print(Panel.fit(
        "[bold cyan]Network Scanner[/bold cyan]\n"
        "[dim]Escáner de vulnerabilidades en red — uso educativo[/dim]",
        border_style="cyan",
    ))

    console.print(
        "\n[bold yellow]⚠  Aviso legal:[/bold yellow] "
        "Escaneá solo redes o dispositivos propios o con permiso explícito.\n"
        "   El escaneo sin autorización puede ser ilegal según tu país.\n"
    )

    args = parse_args()

    # Si no se pasó host por argumento, pedirlo interactivamente
    host = args.host or console.input("[bold]Host a escanear:[/bold] ").strip()
    if not host:
        console.print("[red]Error: debés ingresar un host.[/red]")
        return

    # Parsear el rango de puertos
    try:
        start_port, end_port = map(int, args.ports.split("-"))
    except ValueError:
        console.print("[red]Error: formato de puertos inválido. Usá: inicio-fin (ej: 1-1024)[/red]")
        return

    # Ejecutar el escaneo
    scanner = PortScanner(
        host=host,
        port_range=(start_port, end_port),
        timeout=args.timeout,
        threads=args.threads,
    )
    open_ports = scanner.run()

    # Analizar y mostrar resultados
    analyzer = Analyzer(open_ports)
    analyzer.show_table()
    analyzer.print_summary()
    summary = analyzer.get_summary()

    # Generar reportes
    if open_ports:
        console.print()
        gen = ReportGenerator(host=host, open_ports=open_ports, summary=summary)

        if not args.no_json:
            gen.save_json()
        if not args.no_html:
            gen.save_html()
        if not args.no_db:
            gen.save_to_db()
    else:
        console.print("[dim]No hay resultados para guardar.[/dim]")

    console.print("\n[bold green]Listo.[/bold green]\n")


if __name__ == "__main__":
    main()