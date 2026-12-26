# Mapeo de Controles Normativos (CIS Benchmark, DISA STIG, NIST SP 800-41 / CSF)

Matriz de referencia para fundamentar hallazgos de los 4 dominios de auditoría.

## 1. CIS Cisco IOS / IOS-XE Benchmark v4.1 & Cisco ASA Benchmark v1.1

| ID Control CIS | Descripción del Requisito | Dominio | Severidad Típica |
| :--- | :--- | :--- | :--- |
| **CIS-IOS-1.1.1** | Deshabilitar Telnet y forzar SSHv2 en administración remota | MANAGEMENT_PLANE | CRÍTICA |
| **CIS-IOS-1.1.2** | Restringir VTY mediante `access-class` a subredes de gestión | MANAGEMENT_PLANE | CRÍTICA / ALTA |
| **CIS-IOS-1.1.3** | Habilitar `aaa new-model` con TACACS+/RADIUS y fallback local | MANAGEMENT_PLANE | MEDIA |
| **CIS-IOS-1.2.6** | Configurar `exec-timeout` <= 10 minutos en VTY y consola | MANAGEMENT_PLANE | MEDIA |
| **CIS-IOS-1.3.1** | Habilitar `service password-encryption` | HARDENING_GLOBAL | MEDIA |
| **CIS-IOS-1.3.2** | Usar `enable secret` fuerte (Type 8/9) y eliminar `enable password` | HARDENING_GLOBAL | ALTA / MEDIA |
| **CIS-IOS-1.3.3** | Evitar contraseñas locales tipo 0/7 (reversibles o en claro) | HARDENING_GLOBAL | ALTA / MEDIA |
| **CIS-IOS-1.4.1** | Configurar `banner login` o `banner motd` de advertencia legal | HARDENING_GLOBAL | BAJA |
| **CIS-IOS-1.5.1** | Eliminar comunidades SNMP por defecto, evitar `RW`, usar ACL o SNMPv3 | HARDENING_GLOBAL | ALTA / MEDIA |
| **CIS-IOS-2.1.1** | Deshabilitar servicios innecesarios (`source-route`, `finger`, `bootp`, `pad`) | HARDENING_GLOBAL | ALTA / MEDIA / BAJA |
| **CIS-IOS-2.1.2** | Forzar `ip ssh version 2` (deshabilitar SSHv1) | MANAGEMENT_PLANE | ALTA / MEDIA |
| **CIS-IOS-2.2.2** | Enviar logs a servidor Syslog remoto (`logging host`) | HARDENING_GLOBAL | MEDIA |
| **CIS-IOS-2.2.3** | Prohibir `permit ip any any` en interfaces productivas | DATA_PLANE | CRÍTICA / ALTA |
| **CIS-IOS-2.3.1** | Deshabilitar CDP, `proxy-arp` y `redirects` en interfaces WAN | HARDENING_GLOBAL | MEDIA |
| **CIS-IOS-3.1.2** | Revocar reglas temporales vencidas o inactivas (`hitcnt=0`) | HIGIENE | MEDIA |
| **CIS-IOS-3.1.4** | Eliminar ACLs huérfanas, reglas shadowed y redundantes | DATA_PLANE / HIGIENE | BAJA / MEDIA |
| **CIS-ASA-1.2.1** | Restringir SSH/HTTPS/ASDM en ASA a subredes de gestión dedicadas | MANAGEMENT_PLANE | CRÍTICA / ALTA |
| **CIS-ASA-2.1.4** | Aplicar ACL inbound obligatoria en interfaces de borde y controlar tráfico inter-interfaz | DATA_PLANE | CRÍTICA / MEDIA |

## 2. DISA STIG — Cisco Perimeter L3 / Firewall

* **NET-0405 (Rule Ordering & Shadowing):** Las reglas específicas deben preceder a las generales para no anular bloqueos.
* **NET-0810 (Inbound Management Block):** Prohibir tráfico de gestión (SSH, Telnet, HTTP, SNMP) desde redes no confiables.
* **NET-0920 (Anti-Spoofing & BCP 38):** Acotar orígenes internos a sus subredes reales y bloquear direcciones spoofeables en WAN.
* **NET-1640 (Audit Logging of Denied Traffic):** Registrar descartes finales con `deny ip any any log` hacia Syslog/SIEM.

## 3. NIST SP 800-41 & NIST CSF 2.0

* **NIST SP 800-41:** Política de mínimo privilegio en perímetro, filtrado granular de puertos, sincronización NTP e inventario continuo de reglas.
* **PR.AC-1 / PR.AC-3:** Gestión de credenciales, AAA y acceso remoto seguro (VPN + MFA).
* **PR.AC-4 / PR.AC-5:** Segmentación de zonas (WAN / DMZ / LAN / Gestión) y aislamiento de bases de datos.
* **PR.DS-2 / PR.PT-4:** Cifrado en tránsito (prohibir Telnet, FTP, HTTP, POP3, IMAP, LDAP sin TLS en bordes).
* **DE.CM-1:** Monitoreo continuo y correlación forense en SIEM/Syslog.
