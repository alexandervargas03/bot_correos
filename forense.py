"""
Análisis forense del correo: autenticación (SPF/DKIM/DMARC), cabeceras, coherencia del remitente,
recorrido (Received) y adjuntos con su huella SHA-256 y su tipo REAL (aunque el nombre diga otra cosa).
"""
import hashlib
import ipaddress
import re
from email.utils import parseaddr

EXT_ESPERADA = {
    ".pdf": {"PDF"}, ".png": {"PNG"}, ".jpg": {"JPG"}, ".jpeg": {"JPG"}, ".gif": {"GIF"}, ".rar": {"RAR"},
    ".docx": {"ZIP"}, ".xlsx": {"ZIP"}, ".pptx": {"ZIP"}, ".zip": {"ZIP"}, ".jar": {"ZIP"}, ".docm": {"ZIP"},
    ".xlsm": {"ZIP"}, ".pptm": {"ZIP"}, ".doc": {"OLE", "ZIP"}, ".xls": {"OLE", "ZIP"}, ".ppt": {"OLE", "ZIP"},
    ".exe": {"EXE"}, ".dll": {"EXE"}, ".scr": {"EXE"},
    ".txt": {"TEXTO"}, ".csv": {"TEXTO"}, ".log": {"TEXTO"}, ".json": {"TEXTO"}, ".xml": {"TEXTO"},
    ".html": {"HTML", "TEXTO"}, ".htm": {"HTML", "TEXTO"},
}
NOMBRE_TIPO = {
    "EXE": "Programa ejecutable de Windows", "PDF": "Documento PDF", "ZIP": "Archivo comprimido / Office moderno",
    "RAR": "Archivo comprimido RAR", "OLE": "Documento Office antiguo", "PNG": "Imagen PNG", "JPG": "Imagen JPEG",
    "GIF": "Imagen GIF", "HTML": "Página web / script", "TEXTO": "Texto plano", "DESCONOCIDO": "Tipo no reconocido",
}
SOLO_EJECUTABLES = {"EXE", "HTML"}  # tipos que nunca deberían llegar con otra extensión


def tipo_real(datos):
    """Identifica el tipo de archivo por sus primeros bytes (no por su nombre)."""
    cab = datos[:8]
    if cab[:2] == b"MZ":
        return "EXE"
    if cab[:4] == b"%PDF":
        return "PDF"
    if cab[:4] == b"PK\x03\x04":
        return "ZIP"
    if cab[:4] == b"Rar!":
        return "RAR"
    if cab[:4] == b"\xd0\xcf\x11\xe0":
        return "OLE"
    if cab[:4] == b"\x89PNG":
        return "PNG"
    if cab[:3] == b"\xff\xd8\xff":
        return "JPG"
    if cab[:4] == b"GIF8":
        return "GIF"
    inicio = datos[:200].lstrip().lower()
    if inicio.startswith((b"<!doctype html", b"<html", b"<script", b"<?xml version=\"1.0\"?><html")):
        return "HTML"
    if datos and all(b in b"\r\n\t" or 32 <= b < 127 or b >= 160 for b in datos[:300]):
        return "TEXTO"
    return "DESCONOCIDO"


def _base(dom):
    import detector
    return detector.dominio_base(dom) if dom else ""


def autenticacion(msg):
    texto = " ".join(str(v) for k, v in msg.items() if k.lower() == "authentication-results").lower()
    resultado = {}
    for m in ("spf", "dkim", "dmarc"):
        hallado = re.search(rf"\b{m}=(\w+)", texto)
        resultado[m] = hallado.group(1) if hallado else "ausente"
    return resultado


def _ip_origen(msg):
    for recibido in reversed(msg.get_all("Received", []) or []):
        for ip in re.findall(r"(\d{1,3}(?:\.\d{1,3}){3})", str(recibido)):
            try:
                if ipaddress.ip_address(ip).is_global:
                    return ip
            except ValueError:
                continue
    return ""


def consistencia(msg):
    """Compara el remitente visible con las cabeceras técnicas. ok: True bien, False mal, None informativo."""
    import detector
    _, remitente = parseaddr(str(msg.get("From", "")))
    dom_from = detector.dominio(remitente)
    filas = []
    for etiqueta, cabecera in (("Responder a (Reply-To)", "Reply-To"), ("Ruta de retorno (Return-Path)", "Return-Path")):
        _, valor = parseaddr(str(msg.get(cabecera, "")))
        dom = detector.dominio(valor)
        if not dom:
            filas.append({"campo": etiqueta, "valor": "no indica", "ok": True, "nota": "Sin diferencias"})
        elif _base(dom) == _base(dom_from):
            filas.append({"campo": etiqueta, "valor": dom, "ok": True, "nota": "Coincide con el remitente"})
        else:
            filas.append({"campo": etiqueta, "valor": dom, "ok": False,
                          "nota": f"Distinto al remitente ({dom_from}): las respuestas irían a otro lado"})
    mid = re.search(r"@([^>\s]+)", str(msg.get("Message-ID", "")))
    if mid:
        coincide = _base(mid.group(1).lower()) == _base(dom_from)
        filas.append({"campo": "Servidor que creó el mensaje (Message-ID)", "valor": mid.group(1).lower(), "ok": None,
                      "nota": "Coincide con el remitente" if coincide else
                              "Distinto al remitente; es normal en servicios de correo masivo o en la nube"})
    return filas


def adjuntos(msg):
    resultado = []
    for parte in msg.iter_attachments():
        try:
            datos = parte.get_payload(decode=True) or b""
        except Exception:
            datos = b""
        nombre = parte.get_filename() or "(sin nombre)"
        ext = "." + nombre.lower().rsplit(".", 1)[-1] if "." in nombre else ""
        real = tipo_real(datos)
        esperado = EXT_ESPERADA.get(ext)
        disfrazado = real in SOLO_EJECUTABLES and ext not in (".exe", ".dll", ".scr", ".html", ".htm")
        resultado.append({
            "nombre": nombre, "tamano": len(datos), "sha256": hashlib.sha256(datos).hexdigest() if datos else "",
            "tipo_real": NOMBRE_TIPO[real], "clave_tipo": real,
            "coincide": (real in esperado) if esperado else True, "disfrazado": disfrazado,
        })
    return resultado


def analizar(msg):
    """Informe forense completo de un mensaje ya interpretado (email.message)."""
    def cab(nombre):
        valor = str(msg.get(nombre, "") or "").strip()
        return " ".join(valor.split())[:140] or "—"
    recibidos = msg.get_all("Received", []) or []
    return {
        "autenticacion": autenticacion(msg),
        "cabeceras": [("De", cab("From")), ("Responder a", cab("Reply-To")), ("Ruta de retorno", cab("Return-Path")),
                      ("Para", cab("To")), ("Fecha", cab("Date")), ("Asunto", cab("Subject")),
                      ("ID del mensaje", cab("Message-ID")),
                      ("Programa de envío", cab("X-Mailer") if msg.get("X-Mailer") else cab("User-Agent")),
                      ("Saltos entre servidores", str(len(recibidos))), ("IP de origen", _ip_origen(msg) or "—")],
        "consistencia": consistencia(msg),
        "adjuntos": adjuntos(msg),
    }
