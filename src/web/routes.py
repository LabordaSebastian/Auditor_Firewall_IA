"""Endpoints REST del dashboard simplificado (2 pestañas + Vista Previa Pre-Flight)."""
from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import PlainTextResponse, Response
from pybatfish.exception import BatfishException

from src.batfish_analyzer import BatfishUnavailableError
from src.pdf_generator import build_pdf
from src.web.service import SessionNotFound, service

router = APIRouter(prefix="/api")

MAX_CONFIG_BYTES = 15 * 1024 * 1024  # 15 MB (soporte para ACLs masivas 5k-30k+ líneas)


def _session(session_id: str):
    try:
        return service.get(session_id)
    except SessionNotFound:
        raise HTTPException(404, "Sesión no encontrada. Ejecuta una auditoría primero.")


def _batfish_guard(fn):
    try:
        return fn()
    except BatfishUnavailableError as exc:
        raise HTTPException(503, f"Batfish no disponible: {exc}. Ejecuta 'docker compose up'.")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except BatfishException as exc:
        causes = [ln.strip() for ln in str(exc).splitlines() if ln.strip().startswith("Caused by:")]
        detail = (causes[-1].split(": ", 2)[-1] if causes else str(exc).splitlines()[0])[:240]
        raise HTTPException(502, f"Batfish no pudo resolver la consulta: {detail}")


@router.get("/status")
def status():
    return service.status()


@router.get("/demos")
def demos():
    return service.list_demos()


@router.post("/preview")
async def preview(
    archivo: UploadFile = File(...),
    sanitize: bool = Form(True),
):
    """Vista previa pre-flight de un archivo subido (hasta 15 MB)."""
    content = await archivo.read(MAX_CONFIG_BYTES + 1)
    if len(content) > MAX_CONFIG_BYTES:
        raise HTTPException(413, "El archivo supera 15 MB.")
    try:
        raw = content.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "El archivo debe estar codificado en UTF-8.")
    name = (archivo.filename or "config.cfg").split("/")[-1].split("\\")[-1]
    return service.preview_config(raw, name, sanitize=sanitize)


@router.get("/demo/{sample_id}/preview")
def demo_preview(sample_id: str, sanitize: bool = True):
    """Vista previa pre-flight de un laboratorio demo con guía de vulnerabilidades."""
    try:
        path = service.demo_path(sample_id)
    except FileNotFoundError:
        raise HTTPException(404, "Demo inexistente.")
    return service.preview_config(
        path.read_text(encoding="utf-8"),
        path.name,
        sanitize=sanitize,
        demo_id=sample_id.lower(),
    )


@router.post("/audit")
async def audit(
    archivo: UploadFile = File(...),
    sanitize: bool = Form(True),
    use_ai: bool = Form(True),
):
    content = await archivo.read(MAX_CONFIG_BYTES + 1)
    if len(content) > MAX_CONFIG_BYTES:
        raise HTTPException(413, "El archivo supera 15 MB.")
    try:
        raw = content.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "El archivo debe estar codificado en UTF-8.")
    name = (archivo.filename or "config.cfg").split("/")[-1].split("\\")[-1]
    session = _batfish_guard(lambda: service.run_audit(raw, name, sanitize=sanitize, use_ai=use_ai))
    return service.summary(session)


@router.post("/demo/{sample_id}")
def demo(sample_id: str, sanitize: bool = True, use_ai: bool = True):
    try:
        path = service.demo_path(sample_id)
    except FileNotFoundError:
        raise HTTPException(404, "Demo inexistente.")
    session = _batfish_guard(
        lambda: service.run_audit(
            path.read_text(encoding="utf-8"), path.name, sanitize=sanitize, use_ai=use_ai
        )
    )
    return service.summary(session)


@router.get("/session/{session_id}")
def get_session(session_id: str):
    return service.summary(_session(session_id))


@router.get("/session/{session_id}/sanitization")
def sanitization(session_id: str):
    return service.sanitization_view(_session(session_id))


@router.get("/session/{session_id}/pdf")
def pdf(session_id: str):
    s = _session(session_id)
    return Response(
        build_pdf(s.report, s.topology),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="auditoria_{s.base_name}.pdf"'},
    )


@router.get("/session/{session_id}/markdown")
def markdown(session_id: str):
    s = _session(session_id)
    body = service.build_markdown(s)
    return PlainTextResponse(
        body,
        headers={"Content-Disposition": f'attachment; filename="auditoria_{s.base_name}.md"'},
    )


@router.get("/session/{session_id}/json")
def json_report(session_id: str):
    s = _session(session_id)
    return Response(
        s.report.model_dump_json(indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="auditoria_{s.base_name}.json"'},
    )
