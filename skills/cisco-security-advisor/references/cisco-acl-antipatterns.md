# Antipatrones Comunes en Firewalls Cisco (IOS, IOS-XE y ASA)

## 1. Puertos Críticos Expuestos en Perímetro (WAN)

| Categoría | Protocolo / Puerto | Riesgo Principal |
| :--- | :--- | :--- |
| **Gestión en claro / remota** | Telnet (TCP 23), SSH (TCP 22), RDP (TCP 3389), VNC (TCP 5900), HTTP (TCP 80), Docker API (TCP 2375) | Robo de credenciales, fuerza bruta, RCE o toma total de host/contenedor. |
| **Archivos y compartición** | FTP (TCP 21), TFTP (UDP 69), NetBIOS (UDP 137–139), SMB (TCP 445) | Propagación de ransomware (EternalBlue) y fuga de archivos sin cifrado. |
| **Bases de datos / Cachés** | MSSQL (1433), Oracle (1521), MySQL (3306), PostgreSQL (5432), Redis (6379), Elasticsearch (9200), MongoDB (27017) | Exfiltración directa, secuestro de datos o cifrado de bases. |
| **Directorio y Correo** | SMTP (25), POP3 (110), IMAP (143), LDAP (389) | Credenciales en claro, open relay o enumeración de usuarios. |
| **Amplificación / Gestión UDP** | DNS (53), NTP (123), SNMP (161/162) | Ataques de amplificación DDoS y divulgación de topología. |

## 2. Wildcards / Máscaras Amplias y Rangos Masivos
* `0.0.0.0` = host exacto; `0.0.0.255` = `/24`.
* `0.0.255.255` (`/16`) y `0.255.255.255` (`/8`): riesgo ALTO/MEDIA al autorizar miles o millones de hosts.
* `range 1 65535` o `gt 1023` en WAN: anula el filtrado granular de puertos.

## 3. Reglas Zombi, Temporales y Shadowing
* Reglas con `hitcnt=0` / `(0 matches)`: candidatas seguras a cuarentena y limpieza TCAM.
* Comentarios `remark` con tickets o fechas vencidas: deuda de permisos olvidados.
* Critical Shadowing (`permit` amplio sobre `deny` específico): anula silenciosamente el control de bloqueo.

## 4. Peculiaridades de Cisco ASA 8.3+ y NAT
* En ASA >= 8.3 las ACLs entrantes (`outside`) evalúan la **IP real pre-NAT** del servidor destino.
* `same-security-traffic permit inter-interface` relaja el aislamiento entre zonas del mismo `security-level`.
* La directiva `telnet/http/ssh 0.0.0.0 0.0.0.0 outside` expone el plano de gestión a todo Internet.
