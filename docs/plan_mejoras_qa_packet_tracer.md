# 🛠️ Plan de Mejoras QA — Laboratorio Packet Tracer (`cisco-ai-firewall-auditor`)

* **Fecha de creación:** 2026-12-01
* **Contexto:** Pruebas QA ejecutadas hasta el **Bloque 3 inclusive** (Bloque 4 aún no ejecutado) sobre el laboratorio [`Red_Corporativa_Pruebas.pkt`](../Red_Corporativa_Pruebas.pkt).
* **Estado:** ⏳ **Pendiente de implementación** (guardado para ejecutar en una futura sesión).

---

## 🔍 Resumen y Diagnóstico de las 5 Observaciones

| # | Observación reportada | Causa raíz técnica identificada en el código | Fase |
| :-: | :--- | :--- | :-: |
| **1** | En Bloque 2 (C5), el mensaje sigue recomendando `docker compose up -d` en lugar de `docker compose up`. | El comando con `-d` está hardcodeado en [`src/cli.py`](../src/cli.py#L48) (líneas 48 y 233), [`src/web/routes.py`](../src/web/routes.py#L80) (línea 80) y [`README.md`](../README.md#L75) (línea 75). | **Fase 1** |
| **2** | Aparecieron 6 vulnerabilidades en vez de 7: faltó detectar la regla temporal vencida de RDP (`TCP/3389`). | En Packet Tracer (IOS 2911), al pegar `40 remark ...` con secuencia, el simulador descarta el `remark` y omite números de secuencia en `show running-config`. En [`src/deterministic_advisor.py`](../src/deterministic_advisor.py#L296-L393), el detector de WAN solo busca Telnet (`eq 23`) de forma independiente y exige un `remark` previo para disparar RDP (`eq 3389`). | **Fase 1** |
| **3** | La prueba **T3** obliga a seleccionar `WAN` en origen y `WAN` en destino para probar Telnet hacia la IP del router (`200.45.112.18`). | En [`src/web/static/js/app.js`](../src/web/static/js/app.js#L679-L725), `#simDstZone` solo lista zonas de red (no al propio dispositivo ni a Internet) y `Topo.sendPacket` asigna el nodo destino buscando coincidencia de subred, animando `WAN → WAN` en lugar de apuntar al nodo firewall. | **Fase 2** |
| **4** | En la prueba **T5** (`LAN → Internet`), solo pasa la ida y no la vuelta tanto en Packet Tracer como en la App. | El Digital Twin (Batfish) replica exactamente el comportamiento real de Packet Tracer: `ACL_WAN_IN` es *stateless* y sin `permit tcp any any established` descarta el `SYN-ACK` de retorno. La app ya avisa el retorno denegado, pero falta asistencia directa (comando listo para copiar) y guía clara de T5 vs. T5b. | **Fase 2** |
| **5** | En *Postura & hallazgos* y otras vistas falta mostrar el número de línea real de la configuración y el orden top-down dentro de la ACL. | `HallazgoFirewall` ([`src/models.py`](../src/models.py#L39-L81)) no almacena líneas de config ni orden ordinal en ACL; `BatfishAnalyzer` ([`src/batfish_analyzer.py`](../src/batfish_analyzer.py#L84)) deja `indice_bloqueadora = None` y en configs de Packet Tracer (sin secuencias `10/20/30`) la UI muestra textos genéricos (`sup`, `inf`, `WAN`, `-`). | **Fases 3 y 4** |

---

## 📋 Plan Dividido en 5 Fases (con Testeos Incluidos)

---

### Fase 1 — Mensajes Docker (`docker compose up`) y Reglas Críticas WAN sin `remark` (Obs. 1 y 2)

* **Estado:** `[x]` Implementada (pendiente verificación manual)

#### Alcance técnico y archivos a modificar
1. **Actualizar mensajes Docker sin `-d`:**
   * [`src/cli.py`](../src/cli.py) (líneas 48 y 233): reemplazar `docker compose up -d` por `docker compose up`.
   * [`src/web/routes.py`](../src/web/routes.py) (línea 80): actualizar el detalle del HTTP 503 a `Ejecuta 'docker compose up'.`.
   * [`README.md`](../README.md) (línea 75): actualizar instrucción de arranque del contenedor.
2. **Detección robusta de RDP y puertos críticos en WAN:**
   * [`src/deterministic_advisor.py`](../src/deterministic_advisor.py): detectar puertos administrativos/sensibles expuestos en ACLs de entrada WAN (`3389/RDP`, `22/SSH`, `445/SMB`, `3306/MySQL`, `21/FTP`) de forma independiente a la existencia de `remark` o números de secuencia; si además hay un `remark` temporal/vencido asociado, enriquecer el mismo hallazgo sin duplicarlo. Soportar `remark` con o sin prefijo numérico.
   * [`src/gemini_advisor.py`](../src/gemini_advisor.py): reforzar el prompt para exigir que no se omita ninguna regla en WAN con puertos administrativos (`23`, `3389`, `22`, `445`, `3306`), aun sin comentarios `remark`.
3. **Compatibilidad CLI de la guía del laboratorio:**
   * [`validacion_laboratorio_packet_tracer/GUIA_LAB_PACKET_TRACER.md`](../validacion_laboratorio_packet_tracer/GUIA_LAB_PACKET_TRACER.md): ajustar el script de `R-BORDE-CORP` (en especial la línea `40 remark ...`) para asegurar sintaxis 100 % aceptada sin errores por Packet Tracer 2911.

#### Testeos incluidos — Fase 1
* **Automatizados (`pytest`):**
  * `[x]` [`tests/test_web_api.py`](../tests/test_web_api.py): verificar que el HTTP 503 indique `docker compose up` (y no `-d`) y que los mensajes CLI usen `docker compose up`.
  * `[x]` [`tests/test_lab_fixes.py`](../tests/test_lab_fixes.py): agregar test con salida `show running-config` estilo Packet Tracer **sin secuencias y sin `remark`** comprobando que se detecten **7 hallazgos** (incluyendo `RDP / 3389` en `ACL_WAN_IN`) y que no se dupliquen cuando sí existe `remark`.
  * Comando de ejecución:
    ```bash
    .venv/bin/pytest tests/test_web_api.py tests/test_lab_fixes.py tests/test_zone_advisor.py -v
    ```
* **Manual / Packet Tracer:**
  * `[ ]` Detener Batfish (`docker compose stop`), ejecutar `.venv/bin/python -m src.cli audit ...` y verificar que indique `docker compose up` (sin `-d`). Volver a iniciar con `docker compose up`.
  * `[ ]` Pegar `show running-config` de `R-BORDE-CORP` en el dashboard y verificar los **7 hallazgos** (incluyendo `TCP/3389`).

> **Nota de cierre post-Fase 1 (2026-12-25):** Durante las pruebas manuales sobre el `show running-config` real de Packet Tracer se resolvieron además dos ajustes puntuales:
> 1. **Opción A — Modelo de red (`interfaces · rutas`):** en [`src/web/templates/index.html`](../src/web/templates/index.html) y [`src/web/static/js/app.js`](../src/web/static/js/app.js) se renombró el botón `#btnModel` y se ocultó la sección `Adyacencias L3 (layer3Edges)` cuando viene vacía (`total_enlaces == 0`), evitando ruido en auditorías de un único dispositivo.
> 2. **Fix `ACL_LAN_IN` sin secuencias + rollback Plan C:** en [`src/deterministic_advisor.py`](../src/deterministic_advisor.py), cuando `permit ip any any` no trae número de secuencia (exportación de Packet Tracer), Plan A, Plan B y Plan C ahora generan `no permit ip any any` (en lugar de `no 20`) y el Plan C incluye un rollback completo que elimina todas las reglas que agregó (tanto con secuencias como sin ellas, y en ASA).

---

### Fase 2 — Simulador *Camino del Paquete* Intuitivo y Diagnóstico de Retorno T5 (Obs. 3 y 4)

* **Estado:** `[ ]` Pendiente

#### Alcance técnico y archivos a modificar
1. **Selector de destino claro (sin `WAN → WAN`):**
   * [`src/web/templates/index.html`](../src/web/templates/index.html) y [`src/web/static/js/app.js`](../src/web/static/js/app.js): renombrar *Zona destino* a **Destino (Zona, Equipo o Internet)** organizado en `<optgroup>`:
     * **🛡️ Este dispositivo (IP propia / gestión):** cada interfaz con IP del firewall/router (p. ej. `R-BORDE-CORP · Gi0/0 WAN (200.45.112.18)`), autocompletando su IP exacta.
     * **🌐 Zonas de red:** `DMZ`, `LAN`, `GESTION`, `WAN`.
     * **☁️ Internet / Destino externo (`8.8.8.8`):** autocompleta `8.8.8.8` para probar salidas como T5 sin editar manualmente la IP sobre la subred WAN.
2. **Animación exacta hacia el firewall en el grafo (`Topo.sendPacket`):**
   * En [`src/web/static/js/app.js`](../src/web/static/js/app.js): cuando `dst_ip` coincida con una IP propia de interfaz del firewall/router, animar el paquete hacia el nodo central del firewall (`Internet → WAN → 🛡️ R-BORDE-CORP`).
   * Mostrar etiqueta explicativa clara cuando `disposicion === 'ACCEPTED'` (*Aceptado por el propio dispositivo / Plano de gestión*).
3. **Asistencia proactiva para T5 (retorno TCP bloqueado por ACL sin estado):**
   * En el aviso rojo *Tráfico de retorno DENEGADO* del simulador (`app.js`), agregar un bloque CLI listo para copiar (`ip access-list extended <ACL>` + `permit tcp any any established`).
   * Documentar explícitamente en la guía de pruebas la pareja **T5b (sin `established`: ida ✅ / retorno ⛔)** y **T5 (con `established`: ida ✅ / retorno ✅)**.

#### Testeos incluidos — Fase 2
* **Automatizados (`pytest`):**
  * `[ ]` [`tests/test_tabs_ui.py`](../tests/test_tabs_ui.py) y [`tests/test_web_graph.py`](../tests/test_web_graph.py): verificar la presencia del selector de destino con opciones de dispositivo propio e Internet, y el mapeo de IPs de interfaz al nodo firewall.
  * `[ ]` [`tests/test_lab_fixes.py`](../tests/test_lab_fixes.py): verificar `traceroute` hacia IP propia (`200.45.112.18 TCP 23` → `ACCEPTED`) y flujo `T5` sin/con `established` (ida PERMIT / retorno DENY → ida PERMIT / retorno PERMIT).
  * Comando de ejecución:
    ```bash
    .venv/bin/pytest tests/test_tabs_ui.py tests/test_web_graph.py tests/test_lab_fixes.py -v
    ```
* **Manual / Packet Tracer:**
  * `[ ]` **T3 en la App:** Origen `WAN` (`8.8.8.66`) → Destino `🛡️ R-BORDE-CORP · Gi0/0 (200.45.112.18)` → `Telnet TCP 23` → comprobar animación llegando hasta el nodo del router y resultado `ACCEPTED`.
  * `[ ]` **T5b / T5 (App ↔ Packet Tracer):** probar `LAN (192.168.10.10)` → `☁️ Internet (8.8.8.8)` `HTTP 80` antes de agregar `established` (ambos permiten ida y bloquean retorno; la App ofrece el comando de corrección), luego agregar `permit tcp any any established` en `R-BORDE-CORP` y comprobar navegación web completa en ambos lados.

---

### Fase 3 — Motor Determinístico de Líneas de Configuración y Orden en ACL (Backend Obs. 5)

* **Estado:** `[ ]` Pendiente

#### Alcance técnico y archivos a modificar
1. **Indexador exacto de líneas y orden top-down:**
   * [`src/topology_extractor.py`](../src/topology_extractor.py): extraer para cada ACL la lista ordenada de entradas con `orden_acl` (`1..N`), `numero_linea` (1-based en la config), `secuencia` (si existe), `accion` y `texto_crudo`; indexar también ubicaciones de `line vty`, `snmp-server`, `enable password` y cabeceras de ACLs huérfanas. Soportar IOS con secuencias, IOS sin secuencias (`show running-config` de Packet Tracer) y Cisco ASA.
2. **Extensión retrocompatible de modelos Pydantic:**
   * [`src/models.py`](../src/models.py):
     * En `HallazgoFirewall`: agregar `lineas_config: List[int] = Field(default_factory=list)` y `orden_en_acl: Optional[str] = None`.
     * En `HallazgoMatematico`: agregar `linea_config: Optional[int] = None`, `linea_config_bloqueadora: Optional[int] = None`, `orden_acl: Optional[int] = None` y `orden_acl_bloqueadora: Optional[int] = None`.
     * En `ContextoTopologia`: exponer resumen ordenado de reglas por ACL (`acls_detalle`) para consulta de la UI.
3. **Enriquecimiento determinístico universal:**
   * [`src/deterministic_advisor.py`](../src/deterministic_advisor.py), [`src/batfish_analyzer.py`](../src/batfish_analyzer.py) y [`src/web/service.py`](../src/web/service.py): poblar automáticamente `lineas_config`, `orden_en_acl` y la columna `secuencia` de `DesgloseReglaVisual` (ej. `L51 · #1 (seq 10)` o `L51 · #1`) tanto para hallazgos generados por Gemini como por el motor determinístico, además de las respuestas de `shadowing`, `exposure`, `simulate_packet` (`traceroute`) y `test_filter`.

#### Testeos incluidos — Fase 3
* **Automatizados (`pytest`):**
  * `[ ]` [`tests/test_topology_extractor.py`](../tests/test_topology_extractor.py): validar extracción exacta de `numero_linea` y `orden_acl` en 3 dialectos/formatos: IOS con secuencias (`fw-borde-ios.cfg`), IOS sin secuencias (Packet Tracer) y Cisco ASA (`fw-borde-asa.cfg`).
  * `[ ]` [`tests/test_batfish_analyzer.py`](../tests/test_batfish_analyzer.py) y [`tests/test_zone_advisor.py`](../tests/test_zone_advisor.py): verificar que `shadowing`, `exposure`, `traceroute`, `testFilters` y todos los hallazgos incluyan `linea_config` y `orden_acl` exactos (sin valores genéricos `sup`/`inf`).
  * Comando de ejecución:
    ```bash
    .venv/bin/pytest tests/test_topology_extractor.py tests/test_batfish_analyzer.py tests/test_zone_advisor.py -v
    ```
* **Manual (API/JSON):**
  * `[ ]` Inspeccionar payloads de `/api/audit`, `/api/session/{id}/shadowing` y `/api/session/{id}/testfilter` validando coincidencia 1:1 de `linea_config` con el `.cfg` real.

---

### Fase 4 — Visualización de Líneas y Orden ACL en Dashboard Web y Reportes (Frontend + PDF/MD Obs. 5)

* **Estado:** `[ ]` Pendiente

#### Alcance técnico y archivos a modificar
1. **Pestaña 1 (*Postura & hallazgos*):**
   * [`src/web/static/js/app.js`](../src/web/static/js/app.js) y `src/web/static/css/styles.css`:
     * Badge visible en la cabecera de cada hallazgo: p. ej. **`📍 L51 · #1`** (o **`📍 L51 ↔ L52 · #1 pisa a #2`** en shadowing).
     * En *Regla afectada*: prefijar número de línea real (`51 | permit tcp ...`) y agregar desplegable **"📜 Ver orden completo de la ACL"** mostrando las reglas top-down (`#1..#N`, `L<n>`) con las afectadas resaltadas.
     * En *Comparativa y colisión*: mostrar `L51 · #1` vs `L52 · #2`.
2. **Pestañas 2, 3 y 4 (*What-If*, *Topología & simulación*, *Herramientas Batfish*):**
   * *What-If*: agregar badge `L51 · #1` en cada fila junto al componente/ACL.
   * *Camino del paquete* y *testFilters*: mostrar `Línea X · Regla #Y de <ACL>` junto a la regla decisiva.
   * *Shadowing* y *Puertos expuestos*: mostrar línea real y orden ordinal en sus tablas.
3. **Pestaña 5 (*Reporte ejecutivo* Web) + Exportables:**
   * [`src/report_builder.py`](../src/report_builder.py) y [`src/pdf_generator.py`](../src/pdf_generator.py): incluir la ubicación exacta (`Línea X · Orden #Y`) en la matriz top-down y en cada ficha técnica (Web, Markdown y PDF).

#### Testeos incluidos — Fase 4
* **Automatizados (`pytest`):**
  * `[ ]` [`tests/test_report_builder.py`](../tests/test_report_builder.py), [`tests/test_pdf_generator.py`](../tests/test_pdf_generator.py) y [`tests/test_tabs_ui.py`](../tests/test_tabs_ui.py): verificar que Markdown, PDF y los elementos de la UI incluyan número de línea y orden ACL sin romper tablas ni layout.
  * Comando de ejecución:
    ```bash
    .venv/bin/pytest tests/test_report_builder.py tests/test_pdf_generator.py tests/test_tabs_ui.py -v
    ```
* **Manual (Dashboard Web y PDF):**
  * `[ ]` Auditar la config de Packet Tracer (`R-BORDE-CORP`) y el demo ASA (`fw-borde-asa.cfg`): comprobar badges `📍 L... · #...`, abrir **"📜 Ver orden completo de la ACL"** en el hallazgo de shadowing, revisar What-If, Shadowing, TestFilters y abrir el PDF descargado.

---

### Fase 5 — Integración Final, Regresión Completa y Sincronización Documental (DoD)

* **Estado:** `[ ]` Pendiente

#### Alcance técnico y archivos a modificar
1. Actualizar [`SRS.md`](../SRS.md) registrando las decisiones de diseño adoptadas en las Fases 1–4.
2. Verificar que [`README.md`](../README.md) refleje los comandos y comportamientos actualizados.
3. Verificar higiene del repositorio (`git status`) antes de proponer commits.

#### Testeos finales de aceptación
* `[ ]` Suite completa del repositorio:
  ```bash
  .venv/bin/pytest tests/ -v
  ```
* `[ ]` Validación automática reproducible del laboratorio Packet Tracer:
  ```bash
  .venv/bin/python validacion_laboratorio_packet_tracer/ejecutar_validacion.py
  ```
* `[ ]` Re-ejecutar manualmente **Bloques 2 y 3** (validando las 5 observaciones resueltas) y completar **Bloques 4, 5 y 6** (What-If + Plan C, aplicación en Packet Tracer, re-auditoría final, rollback, ASA, zombis, modo determinístico sin Gemini y exportables).

---

## 💡 Nota rápida para destrabar T5 en `Red_Corporativa_Pruebas.pkt`

Si necesitás probar la navegación completa (ida y retorno) en Packet Tracer antes de implementar el plan, agregá la regla `established` en `ACL_WAN_IN` de `R-BORDE-CORP`:

```cisco
configure terminal
ip access-list extended ACL_WAN_IN
 permit tcp any any established
end
write memory
```

---

## 🔁 Cómo retomar este plan en la próxima sesión

Cuando abras una nueva conversación, podés indicar directamente:
> *"Ejecutá la Fase 1 de `docs/plan_mejoras_qa_packet_tracer.md`"* (o *"Implementá el plan completo de `docs/plan_mejoras_qa_packet_tracer.md` fase por fase con sus testeos"*).
