# Cisco AI Firewall Auditor

Herramienta simplificada y de alto rendimiento para auditar vulnerabilidades en configuraciones de firewalls y routers Cisco (`Cisco IOS`, `IOS-XE`, `Cisco ASA` y salidas `show access-lists`) gestionados desde consola web / nube.

Combina **verificación formal matemática (Batfish en Docker)** con un **motor determinístico de 4 dominios** y, de forma opcional, un **Plan de Remediación Profesional en 4 fases generado por Google Gemini** bajo estricta privacidad **Zero-Leak Total** (IPs públicas, IPs privadas RFC 1918 y secretos).

---

## Qué hace la aplicación (v5.0)

1. **Carga rápida + Vista Previa Pre-Flight (hasta 15 MB):** Arrastra un `.cfg`, pega texto de la consola (`Ctrl+C`/`Ctrl+V`) o abre un laboratorio demo. La vista previa paginada muestra dialecto, alcance detectado (config completa vs. fragmento ACL), errores de sintaxis Batfish y conteo de IPs públicas/privadas/secretos a enmascarar.
2. **Detección completa de vulnerabilidades (4 dominios):**
   * **Data Plane (Batfish formal + ACL):** Critical Shadowing (`permit` sobre `deny`), reglas shadowed/redundantes, puertos críticos expuestos en WAN vía `searchFilters` (TCP/UDP incluyendo `object-group` y rangos), `permit ip/tcp/udp any any`, wildcards `/8`–`/16`, rangos de puertos amplios, interfaces WAN/DMZ sin ACL y `same-security-traffic` en ASA.
   * **Higiene y Ciclo de Vida:** Reglas zombis (`hitcnt=0` / `0 matches`), ACLs huérfanas, reglas temporales/tickets vencidos en `remark` y ausencia de cierre explícito `deny ip any any log`.
   * **Plano de Gestión *(config completa)*:** VTY con Telnet o sin `access-class`, falta de `exec-timeout`, SSHv1 / sin SSHv2, `ip http server` / HTTPS sin ACL, ASA `0.0.0.0/0` y ausencia de AAA.
   * **Hardening Global *(config completa)*:** `enable password`, `no service password-encryption`, contraseñas tipo 0/7, hash MD5 Type 5, comunidades SNMP por defecto/RW/sin ACL, falta de Syslog remoto/NTP/Banner legal y servicios peligrosos (`ip source-route`, `finger`, `bootp`, `pad`, `cdp`/`proxy-arp`/`redirects` en WAN).
   * **Detección inteligente de contexto:** Si pegas solo un `show access-lists`, omite automáticamente controles globales para evitar falsos positivos.
3. **Sanitización Zero-Leak Total `O(N)`:**
   * IPs públicas WAN → **RFC 5737** + desborde automático **RFC 2544** (`198.18.0.0/15`).
   * **IPs privadas RFC 1918** (`10/8`, `172.16/12`, `192.168/16`) → **RFC 6598 (`100.64.0.0/10`)** preservando prefijos `/24` y excluyendo máscaras/wildcards.
   * Secretos Cisco → tokens `<REDACTED_*>`.
   * Desanitización local en una sola pasada `O(N)` que restaura hosts, subredes CIDR (`/24`, `/29`) y notación `.x` en la respuesta de la IA sin colisiones.
4. **Modo Híbrido Aditivo con IA (opcional):**
   * Con el botón IA **apagado**: entrega el 100 % de las vulnerabilidades técnicas al instante.
   * Con el botón IA **activado**: Gemini recibe un inventario completo pero compacto y sanitizado (nunca el `.cfg` crudo de miles de líneas) y suma al reporte:
     1. **Conclusión Ejecutiva** de riesgo real.
     2. **Qué Vulnerabilidades Atacar Primero** (SSVC + NIST SP 800-41 + CIS + DISA STIG, separando *Quick Wins*).
     3. **Plan de Remediación Profesional en 4 Fases con SLAs** (P1 24–48h, P2 7–14d, P3 30d, P4 60d), controles compensatorios y verificación post-cambio en consola (sin comandos CLI ni rollback).
5. **Interfaz Web de 2 Pestañas:**
   * **Hallazgos de vulnerabilidades:** tarjetas KPI de Shadowing, Reglas Zombis y Puertos Críticos, bloque destacado de IA, gráficos donut, buscador, filtros por dominio/ACL y paginación.
   * **Reporte ejecutivo:** visor web nativo (con *Vista papel A4*) y descargas en **PDF**, **Markdown** y **JSON**.

---

## Requisitos e instalación

* Python `>= 3.10` (entorno virtual `.venv`)
* Docker Engine & Docker Compose (para Batfish)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Variables principales en `.env`:
```env
GEMINI_API_KEY="tu_clave_de_google_ai_studio"
GEMINI_MODEL="gemini-2.5-flash"
BATFISH_HOST="localhost"
BATFISH_PORT=9997
```

Iniciar Batfish:
```bash
docker compose up
```

---

## Uso

### Dashboard Web (recomendado)
```bash
.venv/bin/python -m src.cli serve --host 127.0.0.1 --port 8000 --open-browser
```

### Comandos CLI
```bash
# Diagnóstico del entorno (Batfish + Gemini)
.venv/bin/python -m src.cli check-env

# Previsualizar qué IPs públicas, privadas y secretos serán enmascarados
.venv/bin/python -m src.cli sanitize-preview snapshots/lab_cisco_vuln/configs/fw-borde-ios.cfg

# Vista previa pre-flight
.venv/bin/python -m src.cli preview snapshots/lab_cisco_vuln/configs/fw-borde-ios.cfg

# Auditoría completa (genera PDF, Markdown y JSON en reports/)
.venv/bin/python -m src.cli audit snapshots/lab_cisco_vuln/configs/fw-borde-ios.cfg

# Sin IA (solo análisis formal Batfish + motor determinístico de 4 dominios)
.venv/bin/python -m src.cli audit snapshots/lab_cisco_vuln/configs/fw-borde-ios.cfg --no-ai
```

---

## Pruebas automatizadas

```bash
.venv/bin/pytest tests/
```
