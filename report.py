"""
report.py — Genera y guarda reportes de escaneo en JSON, HTML y SQLite.

Uso básico:
    from report import ReportGenerator
    gen = ReportGenerator(host="192.168.1.1", open_ports=resultados)
    gen.save_json()
    gen.save_html()
    gen.save_to_db()
"""

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from rich.console import Console

console = Console()

# Directorio donde se guardan los reportes
OUTPUT_DIR = Path("reports")
DB_FILE = Path("scans.db")


class ReportGenerator:
    """
    Genera reportes de escaneo en múltiples formatos y los guarda en base de datos.

    Args:
        host (str): Host que fue escaneado.
        open_ports (list[dict]): Resultados del escaneo.
        summary (dict): Resumen de riesgos (opcional).

    Ejemplo:
        gen = ReportGenerator("192.168.1.1", open_ports, summary)
        gen.save_json()
        gen.save_html()
        gen.save_to_db()
    """

    def __init__(self, host: str, open_ports: list[dict], summary: dict = None):
        self.host = host
        self.open_ports = open_ports
        self.summary = summary or {}
        self.timestamp = datetime.now()
        self.filename_base = (
            f"{host.replace('.', '_')}_{self.timestamp.strftime('%Y%m%d_%H%M%S')}"
        )
        OUTPUT_DIR.mkdir(exist_ok=True)

    def _build_report_dict(self) -> dict:
        """
        Arma el diccionario base del reporte.

        Returns:
            dict: Reporte con host, fecha, resumen y lista de puertos.
        """
        return {
            "host": self.host,
            "fecha": self.timestamp.isoformat(),
            "resumen": self.summary,
            "puertos_abiertos": self.open_ports,
        }

    def save_json(self) -> Path:
        """
        Guarda el reporte como archivo JSON.

        Returns:
            Path: Ruta al archivo generado.
        """
        path = OUTPUT_DIR / f"{self.filename_base}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self._build_report_dict(), f, indent=4, ensure_ascii=False)
        console.print(f"[green]✓ JSON guardado:[/green] {path}")
        return path

    def save_html(self) -> Path:
        """
        Genera un reporte HTML básico con tabla de resultados.

        Returns:
            Path: Ruta al archivo generado.
        """
        risk_colors = {"ALTO": "#e74c3c", "MEDIO": "#f39c12", "BAJO": "#2ecc71", "INFO": "#3498db"}

        rows = ""
        for entry in self.open_ports:
            color = risk_colors.get(entry["risk"], "#aaa")
            rows += (
                f"<tr>"
                f"<td>{entry['port']}</td>"
                f"<td>{entry['service']}</td>"
                f"<td style='color:{color};font-weight:bold'>{entry['risk']}</td>"
                f"<td>{entry['note']}</td>"
                f"</tr>\n"
            )

        html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <title>Reporte — {self.host}</title>
  <style>
    body {{ font-family: monospace; background: #1e1e2e; color: #cdd6f4; padding: 2rem; }}
    h1 {{ color: #89b4fa; }}
    p  {{ color: #a6adc8; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
    th {{ background: #313244; padding: .6rem 1rem; text-align: left; color: #89b4fa; }}
    td {{ padding: .5rem 1rem; border-bottom: 1px solid #313244; }}
    tr:hover td {{ background: #313244; }}
  </style>
</head>
<body>
  <h1>Reporte de Escaneo</h1>
  <p>Host: <strong>{self.host}</strong> &nbsp;|&nbsp; Fecha: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</p>
  <table>
    <thead>
      <tr><th>Puerto</th><th>Servicio</th><th>Riesgo</th><th>Descripción</th></tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
  <p style="margin-top:2rem;font-size:.85rem;color:#6c7086">
    Generado por network-scanner — solo para uso en redes propias o con permiso explícito.
  </p>
</body>
</html>"""

        path = OUTPUT_DIR / f"{self.filename_base}.html"
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        console.print(f"[green]✓ HTML guardado:[/green] {path}")
        return path

    def save_to_db(self) -> None:
        """
        Guarda el escaneo en una base de datos SQLite local (scans.db).
        Crea las tablas si no existen.

        Tablas:
            scans      — un registro por escaneo (host, fecha, resumen JSON)
            port_results — un registro por puerto abierto encontrado
        """
        con = sqlite3.connect(DB_FILE)
        cur = con.cursor()

        # Crear tablas si no existen
        cur.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                host    TEXT NOT NULL,
                fecha   TEXT NOT NULL,
                resumen TEXT
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS port_results (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id  INTEGER NOT NULL,
                port     INTEGER,
                service  TEXT,
                risk     TEXT,
                note     TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )
        """)

        # Insertar el escaneo principal
        cur.execute(
            "INSERT INTO scans (host, fecha, resumen) VALUES (?, ?, ?)",
            (self.host, self.timestamp.isoformat(), json.dumps(self.summary))
        )
        scan_id = cur.lastrowid

        # Insertar cada puerto encontrado
        for entry in self.open_ports:
            cur.execute(
                "INSERT INTO port_results (scan_id, port, service, risk, note) VALUES (?, ?, ?, ?, ?)",
                (scan_id, entry["port"], entry["service"], entry["risk"], entry["note"])
            )

        con.commit()
        con.close()
        console.print(f"[green]✓ Guardado en DB:[/green] {DB_FILE} (scan_id={scan_id})")