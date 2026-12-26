# Matriz de Priorización Basada en Riesgo (SSVC / NIST SP 800-41 / CIS) y Plan en 4 Fases

Este documento guía la priorización profesional **"Qué Atacar Primero"** y el **Plan de Remediación en 4 Fases con SLAs** para firewalls gestionados desde consola web/nube.

## 1. Criterio de Priorización Real (Más Allá de CVSS Base)

Para ordenar qué vulnerabilidades remediar primero se cruzan **4 ejes**:
1. **Exposición Perimetral (WAN vs. Interna):** Un puerto crítico abierto a Internet (`0.0.0.0/0` o `any`) escala inmediatamente por encima de una falla interna equivalente.
2. **Explotabilidad y Vector:** Protocolos sin cifrado o con explotación masiva (Telnet/23, SMB/445, RDP/3389, bases de datos 1433/3306/5432/27017, Docker/2375, Critical Shadowing `permit` sobre `deny`).
3. **Radio de Impacto (*Blast Radius*):** Riesgo de interrumpir tráfico legítimo al corregir la política:
   * **NULO:** Cambio 100 % seguro (regla shadowed/redundante, zombi `hitcnt=0`, ACL huérfana, servicios legados, Syslog/NTP/Banner).
   * **BAJO:** Baja probabilidad de corte (cierre de Telnet/SMB en WAN, agregar logging final, retirar comunidad SNMP default).
   * **MEDIO:** Requiere validar contadores/dependencias (reordenar Critical Shadowing, cerrar SSH/RDP a VPN, restringir VTY/ASDM, acotar wildcards).
   * **ALTO:** Puede cortar tráfico productivo no documentado si no se audita antes (reemplazar `permit ip any any`, aplicar ACL nueva en interfaz WAN sin filtro).
4. **Esfuerzo y *Quick Wins*:** Cuando dos hallazgos comparten severidad, se priorizan los de impacto **NULO/BAJO** (*Quick Wins*) para reducir riesgo de inmediato sin riesgo de corte.

## 2. Plan de Remediación Profesional en 4 Fases (SLAs Corporativos)

| Fase | Tier / SLA | Qué Incluye | Enfoque Operativo en Consola |
| :--- | :--- | :--- | :--- |
| **Fase 1** | **P1 · 24 – 48 horas** (Emergencia) | Critical Shadowing en WAN, Telnet/SMB/BD/Docker expuestos a Internet, VTY/ASDM abierto a `0.0.0.0/0`, interfaz WAN sin ACL. | Contención inmediata o bloqueo temporal por origen mientras se valida dependencia VPN. |
| **Fase 2** | **P2 · 7 – 14 días** (Corto Plazo) | SSH/RDP/FTP/SNMP/LDAP expuestos en WAN, `enable password`, contraseñas tipo 0/7, SSHv1, HTTP admin sin cifrar, SNMP default/RW, rangos amplios en WAN. | Restricción a orígenes autorizados / VPN, rotación de credenciales y cifrado de gestión. |
| **Fase 3** | **P3 · 30 días** (Hardening Estructural) | `permit ip any any` interno, wildcards `/8`–`/16`, AAA centralizado, Syslog/SIEM remoto, `exec-timeout`, HTTPS admin sin ACL, `cdp`/`proxy-arp`/`redirects` en WAN. | Segmentación basada en logs reales, integración con SIEM/AAA y defensa en profundidad. |
| **Fase 4** | **P4 · 60 días** (Higiene y Gobernanza) | Reglas zombi (`hitcnt=0`), ACLs huérfanas, reglas temporales vencidas, shadowing benigno/redundante, NTP, Banner legal, logging explícito final. | Cuarentena previa, limpieza de memoria TCAM y revisión periódica de excepciones con fecha de expiración. |

## 3. Controles Compensatorios y Verificación Post-Cambio
* **Controles compensatorios temporales:** Cuando una regla P1/P2 no puede cerrarse de inmediato por una dependencia operativa, recomendar lista blanca estricta de IP origen, acceso únicamente por VPN con MFA, inspección/alertas en SIEM y fecha límite de excepción.
* **Verificación post-cambio en consola:** Confirmar que el servicio legítimo sigue operando, comprobar contadores de hits en las nuevas reglas, validar alertas en SIEM/Syslog y volver a ejecutar la auditoría Batfish para certificar el cierre matemático.
