"""
Acciones sobre los correos reales que se muestran en el panel: bloquear dominio, mandar a cuarentena
y marcar como legítimo. Las usa el panel (servidor_web.py), que se abre desde la aplicación.
"""
import json
from datetime import datetime
from pathlib import Path

import configuracion
import detector
import explicador
import historial
import respuesta_automatica as ra
import respuesta_telegram


class ErrorAccion(Exception):
    """Motivo, en palabras sencillas, por el que no se pudo hacer algo."""


def _registro(base):
    return Path(base) / "reportes" / "acciones_panel.jsonl"


def _movidos(base):
    try:
        lineas = _registro(base).read_text(encoding="utf-8").splitlines()
    except OSError:
        return set()
    movidos = set()
    for linea in lineas:
        try:
            d = json.loads(linea)
        except ValueError:
            continue
        if d.get("accion") == "cuarentena":
            movidos.add(d.get("id"))
    return movidos


def _en_riesgo(base):
    """Sospechosos y phishing del historial, sin repetidos y con el más reciente primero."""
    unicos = {}
    for reg in historial.cargar(base, 1000):
        if reg["veredicto"] != "LEGÍTIMO":
            unicos.pop(reg["id"], None)
            unicos[reg["id"]] = reg
    return list(unicos.values())[::-1]


def _contexto(reg):
    """Dónde está el correo ahora, para poder moverlo."""
    ident = str(reg["id"])
    if ident.count("|") >= 2:
        usuario, carpeta, uid = ident.rsplit("|", 2)
        return {"tipo": "imap", "usuario": usuario, "carpeta": carpeta, "uid": uid}
    carpeta = configuracion.cargar().get("carpeta_vigilada")
    if carpeta and (Path(carpeta) / ident).is_file():
        return {"tipo": "carpeta", "ruta": str(Path(carpeta) / ident)}
    return None


def listar(base=None, maximo=60):
    base = Path(base or configuracion.BASE)
    movidos = _movidos(base)
    usuario = configuracion.cargar().get("usuario", "")
    correos = []
    for reg in _en_riesgo(base)[:maximo]:
        dom = reg.get("dominio") or ""
        raiz = detector.dominio_base(dom) if dom else ""
        movido = bool(reg.get("contenido")) or reg["id"] in movidos
        correos.append({
            "id": reg["id"], "fecha": reg.get("fecha", ""), "remitente": reg["remitente"],
            "asunto": reg["asunto"], "veredicto": reg["veredicto"], "puntaje": reg.get("puntaje"),
            "dominio": dom, "hallazgos": reg.get("hallazgos", [])[:5],
            "que_hacer": explicador.explicar(reg)["que_hacer"],
            "bloqueado": raiz in detector.DOMINIOS_BLOQUEADOS,
            "confiable": raiz in detector.DOMINIOS_CONFIABLES,
            "motivo_no_bloqueo": ra.motivo_no_bloqueo(dom, usuario),
            "movido": movido,
            "se_puede_mover": not movido and _contexto(reg) is not None,
        })
    return correos


def _mover(ctx):
    if ctx["tipo"] == "imap":
        import argparse
        import bot_imap
        args = argparse.Namespace(servidor=None, proveedor="gmail", oauth=True,
                                  usuario=ctx["usuario"], client_id=None)
        imap = bot_imap.conectar(args)
        try:
            imap.select(ctx["carpeta"])
            _, datos = imap.uid("SEARCH", None, f"UID {ctx['uid']}")
            if not datos or not datos[0]:  # si ya no está, Gmail respondería OK sin mover nada
                raise ErrorAccion("El correo ya no está en la bandeja de entrada.")
            if not bot_imap.mover_a_cuarentena(imap, ctx["uid"]):
                raise ErrorAccion("Gmail no pudo mover el correo.")
        finally:
            try:
                imap.logout()
            except Exception:
                pass
        return "Correo movido a la carpeta Cuarentena_Bot de tu Gmail."
    return respuesta_telegram._cuarentena(ctx)


def ejecutar(id_correo, accion, base=None):
    """accion: 'bloquear', 'cuarentena' o 'legitimo'. Devuelve el texto de lo que se hizo."""
    base = Path(base or configuracion.BASE)
    reg = next((r for r in _en_riesgo(base) if r["id"] == id_correo), None)
    if reg is None:
        raise ErrorAccion("Ese correo ya no está en la lista.")
    dom = reg.get("dominio") or ""
    if accion == "bloquear":
        motivo = ra.motivo_no_bloqueo(dom, configuracion.cargar().get("usuario", ""))
        if motivo:
            raise ErrorAccion(f"No se bloquea {dom or 'ese dominio'}: {motivo}.")
        texto = f"Dominio {ra.bloquear_dominio(dom)} bloqueado. Sus próximos correos saldrán como phishing."
    elif accion == "legitimo":
        raiz = detector.dominio_base(dom) if dom else ""
        if not raiz or raiz in ra.PROVEEDORES_PUBLICOS:
            raise ErrorAccion("No conviene confiar en todo un proveedor público como Gmail u Outlook.")
        ra.marcar_legitimo(dom)
        texto = f"{raiz} quedó en tu lista de dominios confiables."
    elif accion == "cuarentena":
        ctx = _contexto(reg)
        if ctx is None:
            raise ErrorAccion("No encuentro el correo: ya fue movido o borrado.")
        texto = _mover(ctx)
    else:
        raise ErrorAccion("Acción desconocida.")
    destino = _registro(base)
    destino.parent.mkdir(exist_ok=True)
    with open(destino, "a", encoding="utf-8") as f:
        f.write(json.dumps({"id": id_correo, "accion": accion,
                            "fecha": f"{datetime.now():%Y-%m-%d %H:%M:%S}"}, ensure_ascii=False) + "\n")
    return texto
