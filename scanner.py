"""
scanner.py — Módulo de escaneo de puertos con multithreading.

Uso básico:
    from scanner import PortScanner
    scanner = PortScanner("192.168.1.1")
    resultados = scanner.run()
"""

import socket
import threading
from datetime import datetime
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn

console = Console()

# Servicios conocidos con nivel de riesgo
# Formato: puerto -> (nombre, nivel_riesgo, descripción)
RISKY_SERVICES = {
    21:   ("FTP",        "ALTO",  "Transmite datos sin cifrar"),
    22:   ("SSH",        "BAJO",  "Acceso remoto cifrado — verificar versión"),
    23:   ("Telnet",     "ALTO",  "Protocolo obsoleto sin cifrado"),
    25:   ("SMTP",       "MEDIO", "Servidor de correo — puede ser relay abierto"),
    80:   ("HTTP",       "MEDIO", "Tráfico web sin SSL"),
    443:  ("HTTPS",      "BAJO",  "Tráfico web cifrado"),
    3306: ("MySQL",      "ALTO",  "Base de datos expuesta a la red"),
    5432: ("PostgreSQL", "ALTO",  "Base de datos expuesta a la red"),
    6379: ("Redis",      "ALTO",  "Cache/DB sin autenticación por defecto"),
    8080: ("HTTP-Alt",   "MEDIO", "Puerto alternativo HTTP, puede exponer panel admin"),
    27017:("MongoDB",    "ALTO",  "Base de datos sin auth por defecto"),
}


class PortScanner:
    """
    Escáner de puertos con soporte multihilo.

    Args:
        host (str): IP o dominio a escanear.
        port_range (tuple): Rango de puertos (inicio, fin). Por defecto (1, 1024).
        timeout (float): Tiempo de espera por puerto en segundos. Por defecto 0.5.
        threads (int): Cantidad de hilos paralelos. Por defecto 100.

    Ejemplo:
        scanner = PortScanner("192.168.1.1", port_range=(1, 500))
        resultados = scanner.run()
    """

    def __init__(self, host: str, port_range: tuple = (1, 1024),
                 timeout: float = 0.5, threads: int = 100):
        self.host = host
        self.port_range = port_range
        self.timeout = timeout
        self.threads = threads
        self.open_ports = []          # Lista de puertos abiertos encontrados
        self._lock = threading.Lock() # Lock para acceso seguro entre hilos
        self.start_time = None
        self.end_time = None

    def _resolve_host(self) -> str | None:
        """
        Resuelve el hostname a una dirección IP.

        Returns:
            str | None: IP resuelta, o None si falla la resolución.
        """
        try:
            return socket.gethostbyname(self.host)
        except socket.gaierror:
            console.print(f"[red]✗ No se pudo resolver el host: {self.host}[/red]")
            return None

    def _scan_port(self, port: int) -> None:
        """
        Intenta conectarse a un puerto específico.
        Si está abierto, lo agrega a self.open_ports.

        Args:
            port (int): Número de puerto a escanear.
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((self.host, port))
                if result == 0:
                    # Intentamos obtener el nombre del servicio
                    try:
                        service = socket.getservbyport(port)
                    except OSError:
                        service = "desconocido"

                    risk_info = RISKY_SERVICES.get(port, (service, "INFO", "Sin datos de riesgo"))
                    with self._lock:
                        self.open_ports.append({
                            "port": port,
                            "service": risk_info[0],
                            "risk": risk_info[1],
                            "note": risk_info[2],
                        })
        except Exception:
            pass  # Ignoramos errores de conexión (puerto cerrado o filtrado)

    def run(self) -> list[dict]:
        """
        Ejecuta el escaneo usando múltiples hilos.

        Returns:
            list[dict]: Lista de puertos abiertos con su información de riesgo.
                        Cada elemento tiene: port, service, risk, note.
        """
        ip = self._resolve_host()
        if not ip:
            return []

        self.start_time = datetime.now()
        total_ports = self.port_range[1] - self.port_range[0] + 1
        ports = list(range(self.port_range[0], self.port_range[1] + 1))

        console.print(f"\n[bold cyan]Escáner de Red[/bold cyan]")
        console.print(f"  Host     : [yellow]{self.host}[/yellow] → {ip}")
        console.print(f"  Puertos  : {self.port_range[0]} – {self.port_range[1]} ({total_ports} en total)")
        console.print(f"  Hilos    : {self.threads}")
        console.print(f"  Inicio   : {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}\n")

        # Escaneamos en lotes del tamaño definido por self.threads
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total} puertos"),
            console=console,
        ) as progress:
            task = progress.add_task("Escaneando...", total=total_ports)

            for i in range(0, total_ports, self.threads):
                batch = ports[i:i + self.threads]
                thread_list = []

                for port in batch:
                    t = threading.Thread(target=self._scan_port, args=(port,))
                    thread_list.append(t)
                    t.start()

                for t in thread_list:
                    t.join()

                progress.advance(task, len(batch))

        self.end_time = datetime.now()
        duration = (self.end_time - self.start_time).total_seconds()

        # Ordenamos los resultados por número de puerto
        self.open_ports.sort(key=lambda x: x["port"])

        console.print(f"\n[green]✓ Escaneo completado en {duration:.2f}s[/green]")
        console.print(f"  Puertos abiertos encontrados: [bold]{len(self.open_ports)}[/bold]\n")

        return self.open_ports