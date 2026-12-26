"""Fixtures compartidas para las pruebas del auditor simplificado v5.0."""
import pytest

from src.models import (
    AnalisisRemediacionIA,
    ContextoInterfaz,
    ContextoTopologia,
    DesgloseReglaVisual,
    FaseRemediacionIA,
    HallazgoFirewall,
    NivelImpactoEnum,
    PrioridadAtaqueIA,
    ReporteAuditoriaFirewall,
    ResumenEjecutivo,
    SeveridadEnum,
)

IOS_CONFIG = """hostname R-TEST
enable secret 5 $1$abcd$supersecretvalue
interface GigabitEthernet0/0
 description WAN-INTERNET
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN_IN in
interface GigabitEthernet0/1
 description LAN-INTERNA
 ip address 192.168.1.1 255.255.255.0
interface GigabitEthernet0/2
 description DMZ-SERVIDORES
 ip address 172.16.10.1 255.255.255.0
ip access-list extended ACL_WAN_IN
 10 permit tcp any 172.16.10.0 0.0.0.255 eq 443
 20 deny tcp any host 172.16.10.50 eq 443
 30 permit tcp any host 200.45.112.18 eq 23
end
"""


@pytest.fixture
def sample_ai_plan() -> AnalisisRemediacionIA:
    return AnalisisRemediacionIA(
        conclusion_ejecutiva="El firewall expone servicios críticos en WAN (200.45.112.18) hacia la red interna 192.168.1.0/24.",
        vectores_ataque_principales=["Acceso Telnet sin cifrar desde WAN", "Shadowing crítico en DMZ 172.16.10.0/24"],
        que_atacar_primero=[
            PrioridadAtaqueIA(
                orden=1,
                id_hallazgo="FW-001",
                titulo="Cerrar Telnet en WAN",
                prioridad_sla="P1 (24-48h)",
                justificacion_riesgo="Exposición directa a Internet en texto plano con bajo riesgo operativo.",
                es_quick_win=True,
                accion_consola="Deshabilitar la regla de Telnet en la consola de ACL_WAN_IN.",
            )
        ],
        plan_remediacion_fases=[
            FaseRemediacionIA(
                fase="Fase 1 - P1 Emergencia",
                sla="24 - 48 horas",
                objetivo="Contener exposición crítica en WAN.",
                hallazgos_ids=["FW-001"],
                acciones_clave=["Deshabilitar Telnet TCP/23 en ACL_WAN_IN."],
                controles_compensatorios=["Restringir origen a VPN mientras se coordina cierre."],
                verificacion_post_cambio=["Confirmar en logs que no ingresan paquetes TCP/23."],
            )
        ],
        recomendaciones_gobernanza=["Revisar reglas zombi trimestralmente."],
        marcos_aplicados=["NIST SP 800-41", "CIS Benchmarks", "DISA STIG", "SSVC"],
    )


@pytest.fixture
def sample_report(sample_ai_plan: AnalisisRemediacionIA) -> ReporteAuditoriaFirewall:
    h = HallazgoFirewall(
        id_hallazgo="FW-001",
        acl_o_componente="ACL_WAN_IN",
        linea_o_regla_afectada="30 permit tcp any host 200.45.112.18 eq 23",
        severidad=SeveridadEnum.CRITICA,
        dominio="DATA_PLANE",
        categoria_problema="Exposición Perimetral (Telnet TCP/23)",
        confirmado_por_batfish=True,
        desglose_visual=[
            DesgloseReglaVisual(
                rol="Regla Única",
                secuencia="30",
                accion="PERMIT",
                protocolo="tcp",
                origen="any",
                destino="host 200.45.112.18",
                puerto="eq 23",
                estado_flujo="Expuesto",
            )
        ],
        punto_critico_error="Telnet abierto a Internet",
        controles_normativos=["CIS-IOS-1.1.1 - Sin Telnet: exige SSH."],
        diagnostico_tecnico="Telnet viaja en texto claro exponiendo credenciales.",
        como_mejora_la_red="Cierra Telnet en el perímetro WAN.",
        nivel_impacto_operativo=NivelImpactoEnum.BAJO,
        analisis_blast_radius="Solo afecta acceso legacy no cifrado.",
        accion_recomendada_consola="En la consola de ACL_WAN_IN, deshabilitar el permiso de Telnet TCP/23.",
    )
    resumen = ResumenEjecutivo(
        hostname_detectado="R-TEST",
        dialecto_cisco="Cisco IOS / IOS-XE",
        score_seguridad_actual=30,
        score_seguridad_proyectado=90,
        total_hallazgos=1,
        resumen_gerencial="Riesgo crítico por exposición WAN.",
        orden_prioridad_implementacion=["FW-001"],
    )
    return ReporteAuditoriaFirewall(resumen=resumen, hallazgos=[h], analisis_ia=sample_ai_plan)


@pytest.fixture
def sample_topology() -> ContextoTopologia:
    return ContextoTopologia(
        hostname="R-TEST",
        dialecto="Cisco IOS / IOS-XE",
        es_config_completa=True,
        interfaces={
            "GigabitEthernet0/0": ContextoInterfaz(
                nombre="GigabitEthernet0/0",
                descripcion="WAN-INTERNET",
                ip_address="200.45.112.18",
                mascara="255.255.255.248",
                acl_in="ACL_WAN_IN",
            ),
            "GigabitEthernet0/1": ContextoInterfaz(
                nombre="GigabitEthernet0/1",
                descripcion="LAN-INTERNA",
                ip_address="192.168.1.1",
                mascara="255.255.255.0",
            ),
        },
        acls_activas=["ACL_WAN_IN"],
        total_lineas_config=22,
    )
