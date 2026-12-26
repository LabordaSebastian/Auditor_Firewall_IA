from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from src.batfish_analyzer import BatfishAnalyzer
from src.config import BATFISH_HOST, BATFISH_PORT, GEMINI_API_KEY, GEMINI_MODEL, REPORTS_DIR
from src.deterministic_advisor import DeterministicFirewallAdvisor
from src.gemini_advisor import GeminiFirewallAdvisor
from src.models import AnalisisRemediacionIA, ContextoTopologia, ExposicionPuertoFormal, ReporteAuditoriaFirewall
from src.report_builder import ReportBuilder
from src.sanitizer import ConfigSanitizer
from src.topology_extractor import CiscoTopologyExtractor, build_zones

app = typer.Typer(
    name="cisco-ai-firewall-auditor",
    help="Auditor de vulnerabilidades para firewalls Cisco (Batfish formal + motor 4 dominios + Plan IA opcional).",
    add_completion=False,
)
console = Console()


@app.command()
def check_env():
    """Verifica el estado del entorno: Batfish y Gemini API."""
    console.print(Panel.fit("[bold blue]Diagnóstico del Entorno del Sistema[/bold blue]", border_style="blue"))

    if GEMINI_API_KEY:
        masked_key = f"{GEMINI_API_KEY[:6]}...{GEMINI_API_KEY[-4:]}"
        console.print(f"✅ [bold green]GEMINI_API_KEY:[/bold green] Configurada ({masked_key})")
        console.print(f"   Modelo objetivo: [cyan]{GEMINI_MODEL}[/cyan]")
    else:
        console.print("⚠️ [bold yellow]GEMINI_API_KEY:[/bold yellow] No encontrada en .env (el análisis técnico local seguirá funcionando)")

    try:
        analyzer = BatfishAnalyzer(host=BATFISH_HOST, port=BATFISH_PORT)
        analyzer.connect()
        console.print(f"✅ [bold green]Batfish:[/bold green] Conectado exitosamente en {BATFISH_HOST}:{BATFISH_PORT}")
    except Exception as e:
        console.print(f"❌ [bold red]Batfish:[/bold red] No disponible ({e})")
        console.print("   [bold yellow]Batfish es un requisito obligatorio del sistema.[/bold yellow]")
        console.print("   [dim]Inicia el servicio ejecutando:[/dim] [cyan]docker compose up[/cyan]")


@app.command()
def sanitize_preview(
    config_path: Path = typer.Argument(..., help="Ruta al archivo de configuración Cisco (.cfg)"),
):
    """Muestra qué IPs públicas, IPs privadas RFC 1918 y secretos serán enmascarados."""
    if not config_path.exists():
        console.print(f"[bold red]Error:[/bold red] El archivo {config_path} no existe.")
        raise typer.Exit(code=1)

    raw_text = config_path.read_text(encoding="utf-8")
    _, lookup_map = ConfigSanitizer().sanitize(raw_text, source_filename=config_path.name, sanitize_private=True)

    table = Table(title="Resumen de Sanitización Zero-Leak (RFC 5737/2544 + RFC 6598 + Secretos)")
    table.add_column("Tipo", style="cyan")
    table.add_column("Original / Real", style="red")
    table.add_column("Enmascarado / Sintético", style="green")

    for synth, real in lookup_map.get("ip_mappings", {}).items():
        table.add_row("IP Pública WAN", real, synth)
    for synth, real in lookup_map.get("private_ip_mappings", {}).items():
        table.add_row("IP Privada RFC 1918", real, synth)
    for token, secret in lookup_map.get("secret_mappings", {}).items():
        table.add_row("Secreto Cisco", f"{secret[:4]}***" if len(secret) > 4 else "***", token)

    console.print(table)


def _preview_data(config_path: Path) -> dict:
    from src.web.service import service

    demo_id = None
    for sample in ("ios", "asa"):
        try:
            if service.demo_path(sample).resolve() == config_path.resolve():
                demo_id = sample
        except FileNotFoundError:
            continue
    return service.preview_config(config_path.read_text(encoding="utf-8"), config_path.name, demo_id=demo_id)


def _print_preview(data: dict) -> None:
    san = data["sanitizacion"]
    console.print(
        Panel.fit(
            f"[bold]{data['hostname']}[/bold] · {data['dialecto']}\n"
            f"[dim]{data['archivo']} · {data['tamano_humano']} · {data['total_lineas']} líneas[/dim]\n"
            f"Alcance: [cyan]{'Config completa (4 dominios)' if data.get('es_config_completa', True) else 'Fragmento parcial de ACLs'}[/cyan]\n"
            f"Interfaces: [cyan]{len(data['interfaces'])}[/cyan] · ACLs aplicadas: [cyan]{len(data['acls_activas'])}[/cyan] · "
            f"ACLs huérfanas: [yellow]{len(data['acls_huerfanas'])}[/yellow] · "
            f"Reglas zombi (hitcnt=0): [yellow]{len(data.get('reglas_zombi', []))}[/yellow]\n"
            f"A enmascarar: [yellow]{san.get('ips_publicas', 0)}[/yellow] IPs públicas · "
            f"[yellow]{san.get('ips_privadas', 0)}[/yellow] IPs privadas · "
            f"[yellow]{san.get('secretos', 0)}[/yellow] secretos",
            title="🔎 Vista previa pre-flight",
            border_style="cyan",
        )
    )
    sintaxis = data["sintaxis"]
    if not sintaxis["disponible"]:
        console.print(f"[dim]ℹ️ Control de sintaxis no disponible: {sintaxis['error']}[/dim]")
    elif sintaxis["problemas"]:
        console.print(f"[bold yellow]⚠️ Batfish no reconoce {len(sintaxis['problemas'])} línea(s):[/bold yellow]")
        for issue in sintaxis["problemas"]:
            console.print(f"  • línea {issue['lineas']}: [dim]{issue['linea_texto']}[/dim] ({issue['tipo']})")
    else:
        console.print("[green]✅ Batfish parseó toda la configuración sin líneas no reconocidas.[/green]")


@app.command()
def preview(
    config_path: Path = typer.Argument(..., help="Ruta al archivo de configuración Cisco (.cfg)"),
):
    """Vista previa pre-flight de una configuración antes de auditar."""
    if not config_path.exists():
        console.print(f"[bold red]Error:[/bold red] El archivo {config_path} no existe.")
        raise typer.Exit(code=1)
    _print_preview(_preview_data(config_path))


@app.command()
def audit(
    config_path: Path = typer.Argument(..., help="Ruta al archivo de configuración Cisco (.cfg)"),
    sanitize: bool = typer.Option(True, "--sanitize/--no-sanitize", help="Activar sanitización total (públicas + privadas + secretos)"),
    use_ai: bool = typer.Option(True, "--ai/--no-ai", help="Sumar Conclusión y Plan de Remediación en 4 fases con Gemini"),
    output_dir: Path = typer.Option(REPORTS_DIR, "--output", "-o", help="Directorio para los reportes generados"),
    preview_first: bool = typer.Option(False, "--preview", help="Mostrar la vista previa y pedir confirmación antes de auditar"),
):
    """
    Audita una configuración Cisco y exporta los reportes PDF, Markdown y JSON (sin scripts CLI):
    Topología -> Batfish Formal (1 snapshot) -> Motor 4 Dominios -> Plan de Remediación IA (opcional).
    """
    if not config_path.exists():
        console.print(f"[bold red]Error:[/bold red] El archivo {config_path} no existe.")
        raise typer.Exit(code=1)

    if preview_first:
        _print_preview(_preview_data(config_path))
        if not typer.confirm("¿Desea iniciar la auditoría completa?", default=True):
            raise typer.Exit(code=0)

    raw_config = config_path.read_text(encoding="utf-8")
    normalized = CiscoTopologyExtractor.normalize_cli_paste(raw_config)

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
        t1 = progress.add_task("[cyan]1/4 · Sanitizando IPs públicas, privadas y secretos...", total=None)
        if sanitize:
            _, lookup_map = ConfigSanitizer().sanitize(normalized, source_filename=config_path.name, sanitize_private=True)
            meta = lookup_map["metadata"]
            progress.update(
                t1,
                description=(
                    f"[green]1/4 · Sanitización lista.[/green] "
                    f"({meta['total_public_ips_masked']} públicas, {meta['total_private_ips_masked']} privadas, {meta['total_secrets_masked']} secretos)"
                ),
            )
        else:
            lookup_map = {"ip_mappings": {}, "private_ip_mappings": {}, "private_prefix_mappings": {},
                          "private_prefix16_mappings": {}, "net_mappings": {}, "secret_mappings": {}}
            progress.update(t1, description="[yellow]1/4 · Sanitización desactivada.[/yellow]")

        t2 = progress.add_task("[cyan]2/4 · Extrayendo topología y contexto...", total=None)
        topology = CiscoTopologyExtractor(normalized).extract_topology()
        if sanitize:
            ConfigSanitizer.add_network_mappings(topology, lookup_map)
        zones = build_zones(topology)
        wan_acls = [
            topology.interfaces[z["interfaz"]].acl_in
            for z in zones
            if z["zona"] == "WAN" and z["interfaz"] in topology.interfaces and topology.interfaces[z["interfaz"]].acl_in
        ]
        if not wan_acls:
            wan_acls = [a for a in topology.acls_activas if "WAN" in a.upper() or "OUTSIDE" in a.upper()]
        if not wan_acls and not topology.es_config_completa and topology.acls_activas:
            wan_acls = [topology.acls_activas[0]]
        progress.update(
            t2,
            description=f"[green]2/4 · Topología lista.[/green] ({topology.hostname}, {topology.dialecto}, {len(topology.reglas_zombi)} zombis)",
        )

        t3 = progress.add_task("[cyan]3/4 · Verificación formal Batfish (1 snapshot)...", total=None)
        try:
            bf = BatfishAnalyzer(host=BATFISH_HOST, port=BATFISH_PORT)
            bf.connect()
            math_findings, exposed_ports = bf.analyze_snapshot_full(
                normalized, config_filename=config_path.name, wan_acls=wan_acls
            )
            progress.update(
                t3,
                description=(
                    f"[green]3/4 · Batfish completado.[/green] "
                    f"({len(math_findings)} shadowing/redundantes, {len(exposed_ports)} puertos críticos expuestos)"
                ),
            )
        except Exception as e:
            progress.stop()
            console.print(
                Panel(
                    f"[bold red]Batfish no disponible en {BATFISH_HOST}:{BATFISH_PORT}[/bold red]\n"
                    f"Detalle: {e}\n\n👉 Inicia el contenedor con: [cyan]docker compose up[/cyan]",
                    title="⚠️ Falla de Verificación Formal",
                    border_style="red",
                )
            )
            raise typer.Exit(code=1)

        report = DeterministicFirewallAdvisor().analyze(
            normalized,
            topology,
            math_findings,
            exposed_ports,
            coverage_warnings=bf.last_warnings,
        )
        if bf.last_warnings:
            for warn in bf.last_warnings:
                console.print(f"[yellow]⚠️ {warn}[/yellow]")

        ai_warning: Optional[str] = None
        if use_ai:
            t4 = progress.add_task(f"[cyan]4/4 · Generando Conclusión y Plan de Remediación IA ({GEMINI_MODEL})...", total=None)
            if not GEMINI_API_KEY:
                ai_warning = "GEMINI_API_KEY no configurada; se exportó el informe técnico determinístico completo."
                progress.update(t4, description=f"[yellow]4/4 · {ai_warning}[/yellow]")
            else:
                try:
                    san_report = ReporteAuditoriaFirewall.model_validate_json(
                        ConfigSanitizer.apply_lookup(report.model_dump_json(), lookup_map)
                    ) if sanitize else report
                    san_topo = ContextoTopologia.model_validate_json(
                        ConfigSanitizer.apply_lookup(topology.model_dump_json(), lookup_map)
                    ) if sanitize else topology
                    san_exp = [
                        ExposicionPuertoFormal.model_validate_json(
                            ConfigSanitizer.apply_lookup(e.model_dump_json(), lookup_map)
                        )
                        for e in exposed_ports
                    ] if sanitize else exposed_ports

                    ai_plan = GeminiFirewallAdvisor().generate_remediation_plan(san_report, san_topo, san_exp)
                    if sanitize:
                        ai_plan = AnalisisRemediacionIA.model_validate_json(
                            ConfigSanitizer.desanitize(ai_plan.model_dump_json(), lookup_map)
                        )
                    report.analisis_ia = ai_plan
                    progress.update(t4, description="[green]4/4 · Plan de Remediación IA generado y desanitizado localmente.[/green]")
                except Exception as exc:
                    ai_warning = f"No se pudo generar el Plan IA ({type(exc).__name__}); se conserva el informe técnico completo."
                    progress.update(t4, description=f"[yellow]4/4 · {ai_warning}[/yellow]")

        builder = ReportBuilder(output_dir=output_dir)
        paths = builder.generate_all(report, topology, lookup_map, base_name=config_path.stem)

    if ai_warning:
        console.print(f"\n[yellow]⚠️ {ai_warning}[/yellow]")

    summary_table = Table(title=f"Hallazgos - {report.resumen.hostname_detectado}")
    summary_table.add_column("ID", style="dim")
    summary_table.add_column("Dominio", style="blue")
    summary_table.add_column("Componente", style="cyan")
    summary_table.add_column("Severidad", style="bold")
    summary_table.add_column("Vulnerabilidad", style="white")
    for h in report.hallazgos[:40]:
        color = "red" if h.severidad.value in {"CRITICA", "ALTA"} else "yellow" if h.severidad.value == "MEDIA" else "green"
        summary_table.add_row(h.id_hallazgo, h.dominio, h.acl_o_componente, f"[{color}]{h.severidad.value}[/{color}]", h.categoria_problema)
    console.print(summary_table)

    console.print(
        Panel(
            f"[bold]Postura Actual:[/bold] [red]{report.resumen.score_seguridad_actual}/100[/red]  "
            f"[bold]Proyectada:[/bold] [green]{report.resumen.score_seguridad_proyectado}/100[/green]\n"
            f"[bold]Entregables:[/bold]\n"
            f"  📄 PDF:      [cyan]{paths['pdf']}[/cyan]\n"
            f"  📝 Markdown: [cyan]{paths['markdown']}[/cyan]\n"
            f"  📊 JSON:     [cyan]{paths['json']}[/cyan]",
            title="🎯 Auditoría Finalizada",
            border_style="green",
        )
    )


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Interfaz de escucha (por defecto solo local)"),
    port: int = typer.Option(8000, "--port", help="Puerto del dashboard"),
    open_browser: bool = typer.Option(False, "--open-browser", help="Abrir el navegador automáticamente"),
):
    """Lanza el dashboard web simplificado (Hallazgos + Vista Previa + Reporte Ejecutivo PDF/MD/JSON)."""
    import threading
    import webbrowser
    import uvicorn

    url = f"http://{host}:{port}"
    console.print(
        Panel.fit(
            f"[bold cyan]Cisco AI Firewall Auditor[/bold cyan]\n"
            f"[dim]URL:[/dim] [bold green]{url}[/bold green]\n"
            f"[dim]Batfish:[/dim] {BATFISH_HOST}:{BATFISH_PORT}   [dim]Modelo IA:[/dim] {GEMINI_MODEL}\n"
            f"[dim]Detener con Ctrl+C[/dim]",
            border_style="cyan",
        )
    )
    if host not in {"127.0.0.1", "localhost"}:
        console.print("[bold yellow]⚠️ El dashboard no tiene autenticación: no lo expongas fuera de redes de confianza.[/bold yellow]")
    if open_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run("src.web.app:app", host=host, port=port, log_level="warning")


if __name__ == "__main__":
    app()
