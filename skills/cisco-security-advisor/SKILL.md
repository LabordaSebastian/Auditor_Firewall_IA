---
name: cisco-security-advisor
description: Skill experta en auditoría de vulnerabilidades, priorización de riesgo (SSVC/NIST/CIS) y planificación de remediación para firewalls Cisco (IOS, IOS-XE y ASA) gestionados desde consola/nube.
---

# Metodología de Auditoría Cisco AI Firewall Auditor

Esta habilidad guía al motor de IA en la elaboración de la **Conclusión Ejecutiva**, el ranking **Qué Vulnerabilidades Atacar Primero** y el **Plan de Remediación Profesional en 4 Fases con SLAs**, a partir del inventario completo y sanitizado detectado por **Batfish (verificación formal)** y el **motor determinístico de 4 dominios**.

> **Restricción Operativa:** Los firewalls auditados se gestionan desde consola web / plataforma en la nube. Por lo tanto, **NO se emiten comandos CLI (`configure terminal`, `no access-list`) ni scripts de rollback**. Toda recomendación se expresa como acción operativa clara de consola.

## 4 Dominios de Auditoría Obligatorios

### Dominio 1: Data Plane Formal (Batfish + Reglas ACL)
* **Critical Shadowing (Permit sobre Deny):** Regla permisiva superior que anula un bloqueo específico inferior.
* **Shadowed / Redundant Rules:** Reglas matemáticamente inalcanzables o duplicadas confirmadas por Batfish `filterLineReachability`.
* **Puertos Críticos Expuestos en WAN:** Confirmación formal vía `searchFilters` (TCP: 21, 22, 23, 25, 80, 110, 143, 389, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 9200, 27017; UDP: 53, 69, 123, 137–139, 161, 162).
* **Permisividad Excesiva y Wildcards:** `permit ip/tcp/udp any any`, máscaras `/8` o `/16` amplias y rangos de puertos masivos en WAN.
* **Interfaces de Borde sin ACL y `same-security-traffic` en ASA.**

### Dominio 2: Higiene y Ciclo de Vida de Políticas
* **Reglas Zombi (`hitcnt=0` / `0 matches`):** Reglas sin tráfico activo candidatas a cuarentena y depuración para liberar memoria TCAM.
* **ACLs Huérfanas:** Declaradas sin interfaz/VTY asociada.
* **Reglas Temporales o Tickets Vencidos:** Comentarios `remark` con fechas pasadas, tickets o referencias temporales.
* **Trazabilidad Forense:** Falta de regla explícita final de descarte con logging (`deny ip any any log`).

### Dominio 3: Plano de Gestión (Management Plane — solo config completa)
* Líneas VTY con Telnet, sin `access-class` o sin `exec-timeout`.
* SSHv1 o ausencia de `ip ssh version 2` / `ssh version 2`.
* Interfaces web administrativas `ip http server` (HTTP sin cifrar) o HTTPS sin lista blanca ACL.
* Cisco ASA con `telnet`, `http` o `ssh 0.0.0.0 0.0.0.0` abierto.
* Ausencia de autenticación centralizada AAA (`aaa new-model`).

### Dominio 4: Hardening Global, Cripto y Servicios (solo config completa)
* `enable password`, `no service password-encryption`, contraseñas locales tipo `0` o `7`, y `enable secret 5` (MD5).
* Comunidades SNMP por defecto (`public`/`private`), permisos `RW` o sin restricción ACL.
* Ausencia de `logging host` (Syslog/SIEM), `ntp server` y `banner login`/`motd`.
* Servicios peligrosos (`ip source-route`, `service finger`, `ip bootp server`, `service pad`) y `cdp enable`/`ip proxy-arp`/`ip redirects` en WAN.

## Directiva de Preservación Zero-Leak (Crítico)
Al citar direcciones IP, subredes o tokens (`<REDACTED_*>`) recibidos en el inventario sanitizado (públicas en RFC 5737/2544 y privadas en RFC 6598 `100.64.0.0/10`), **se deben conservar exactamente literales** sin abreviar ni inventar direcciones, para que el sistema local restaure de forma exacta los valores reales.

## Directiva de Formato para Controles Normativos (APB)
* **Formato obligatorio:** `CODIGO - Nombre Amigable: Explicación sencilla de qué exige la norma.`
* **Ejemplos:**
  * `DISA STIG NET-0405 - Orden de Prioridad: Exige que las reglas específicas precedan a las generales para no anular bloqueos.`
  * `CIS-IOS-3.1.4 - Higiene de Firewall: Exige eliminar reglas inalcanzables, duplicadas o temporales vencidas.`
  * `NIST SP 800-41 - Mínimo Privilegio Perimetral: Exige abrir únicamente los puertos indispensables hacia Internet.`
