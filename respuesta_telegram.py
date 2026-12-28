"""
Respuesta a incidentes desde el celular (SOAR de bolsillo).

Cuando el bot detecta un phishing, manda a Telegram un mensaje con botones:
    🚫 Bloquear dominio   -> el dominio entra a dominios_bloqueados.txt y los próximos correos suyos son PHISHING.
    🗑 Cuarentena         -> mueve el correo a Cuarentena_Bot (Gmail) o a la subcarpeta _cuarentena (carpeta .eml).
    ✅ Es legítimo        -> el dominio pasa a dominios_confiables.txt (el bot aprende de tu decisión; solo cuenta
                            si el correo además pasa DMARC, igual que el resto de dominios confiables).

La aplicación escucha los toques de los botones mientras está abierta. Solo se aceptan toques del chat
configurado (telegram_chat_id); cualquier otro usuario es ignorado.
Las alertas de la presentación del panel web AEGIS son simuladas (demo=True): no escriben ningún archivo ni tocan el buzón.
Las alertas reales de la aplicación sí ejecutan las acciones.
"""
import argparse
import json
import shutil
import threading
import urllib.request
import uuid
from pathlib import Path

import configuracion
import detector
import notificador

MAX_ALERTAS_GUARDADAS = 200
_candado = threading.Lock()
_observadores = []
_parar = threading.Event()
_hilo = None


# ---------------------------------------------------------------- avisos hacia la ventana
def suscribir(fn):
    """fn(texto) se llama (desde otro hilo) cada vez que alguien toca un botón en Telegram."""
    if fn not in _observadores:
        _observadores.append(fn)


def desuscribir(fn):
    if fn in _observadores:
        _observadores.remove(fn)


def _avisar_ui(texto):
    print(texto)
    for fn in list(_observadores):
        try:
            fn(texto)
        except Exception:
            pass


# ---------------------------------------------------------------- alertas guardadas
def _ruta(nombre):
    return configuracion.BASE / nombre


def _leer():
    try:
        return json.loads(_ruta("alertas_pendientes.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def _guardar(datos):
    while len(datos) > MAX_ALERTAS_GUARDADAS:
        datos.pop(next(iter(datos)))
    _ruta("alertas_pendientes.json").write_text(json.dumps(datos, ensure_ascii=False), encoding="utf-8")


def _contexto(r, demo):
    """Datos para poder actuar después sobre el correo (dónde está guardado)."""
    ctx = {"demo": demo}
    if demo:
        return ctx
    cfg = configuracion.cargar()
    if cfg.get("fuente") == "carpeta" and cfg.get("carpeta_vigilada") and r.get("archivo"):
        ctx.update(tipo="carpeta", ruta=str(Path(cfg["carpeta_vigilada"]) / r["archivo"]))
    elif str(r.get("id", "")).count("|") >= 2:
        usuario, carpeta, uid = str(r["id"]).rsplit("|", 2)
        ctx.update(tipo="imap", usuario=usuario, carpeta=carpeta, uid=uid)
    return ctx


# ---------------------------------------------------------------- Telegram
def _api(token, metodo, datos, timeout=15):
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{metodo}",
                                 data=json.dumps(datos).encode("utf-8"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _texto_alerta(r, demo):
    icono = notificador.ICONOS.get(r["veredicto"], "⚠️")
    lineas = [("🎬 DEMO · " if demo else "") + f"{icono} {r['veredicto']} ({r['puntaje']}/100)",
              f"De: {notificador._corto(r['remitente'], 80)}",
              f"Asunto: {notificador._corto(r['asunto'], 80)}"]
    for h in r["hallazgos"][:3]:
        lineas.append("• " + notificador._corto(h, 90))
    auto = r.get("accion_automatica")
    if auto and auto != "Ninguna" and not demo:
        lineas.append("🤖 Acción automática: " + notificador._corto(auto, 160))
    if r.get("dominio_bloqueado_auto") and not demo:
        lineas.append("\n¿Fue un error? Toca «Es legítimo» para desbloquear el dominio.")
    else:
        lineas.append("\n¿Qué hago con este correo?")
    return "\n".join(lineas)


def enviar_alerta(r, demo=False):
    """Manda la alerta con botones. Devuelve True si Telegram la aceptó."""
    cred = notificador.credenciales_telegram()
    if not cred:
        return False
    token, chat = cred
    dom = detector.dominio(r["remitente"])
    aid = uuid.uuid4().hex[:8]
    with _candado:
        datos = _leer()
        datos[aid] = {"dominio": dom, "base": detector.dominio_base(dom), "asunto": r["asunto"],
                      "resuelta": "", "ctx": _contexto(r, demo)}
        _guardar(datos)
    fila = []  # lo que el bot ya hizo solo no se ofrece de nuevo
    if not (r.get("dominio_bloqueado_auto") and not demo):
        fila.append({"text": "🚫 Bloquear dominio", "callback_data": f"b:{aid}"})
    if not (r.get("movido_auto") and not demo):
        fila.append({"text": "🗑 Cuarentena", "callback_data": f"q:{aid}"})
    teclado = {"inline_keyboard": ([fila] if fila else [])
               + [[{"text": "✅ Es legítimo", "callback_data": f"l:{aid}"}]]}
    try:
        res = _api(token, "sendMessage", {"chat_id": chat, "text": _texto_alerta(r, demo)[:4000],
                                          "reply_markup": teclado})
        return bool(res.get("ok"))
    except Exception as e:
        print(f"⚠️  No se pudo enviar la alerta con botones ({notificador.describir_error(e)}).")
        return False


def enviar_alerta_demo(r):
    return enviar_alerta(r, demo=True)


def enviar_acciones(malos, maximo=3):
    """Tras el resumen de cada revisión: alertas con botones para los casos más graves."""
    if not configuracion.cargar().get("botones_telegram", True):
        return
    ordenados = sorted(malos, key=lambda r: -r["puntaje"])[:maximo]
    for r in ordenados:
        enviar_alerta(r)


# ---------------------------------------------------------------- acciones
def _agregar_linea(nombre, dominio):
    ruta = _ruta(nombre)
    actuales = ruta.read_text(encoding="utf-8").splitlines() if ruta.exists() else []
    if dominio not in {l.strip().lower() for l in actuales}:
        with open(ruta, "a", encoding="utf-8") as f:
            if actuales and not ruta.read_text(encoding="utf-8").endswith("\n"):
                f.write("\n")
            f.write(dominio + "\n")


def _quitar_linea(nombre, dominio):
    ruta = _ruta(nombre)
    if ruta.exists():
        lineas = [l for l in ruta.read_text(encoding="utf-8").splitlines() if l.strip().lower() != dominio]
        ruta.write_text("\n".join(lineas) + ("\n" if lineas else ""), encoding="utf-8")


def _cuarentena(ctx):
    if ctx.get("tipo") == "imap":
        import bot_imap
        args = argparse.Namespace(servidor=None, proveedor="gmail", oauth=True,
                                  usuario=ctx["usuario"], client_id=None)
        imap = bot_imap.conectar(args)
        try:
            imap.select(ctx["carpeta"])
            if not bot_imap.mover_a_cuarentena(imap, ctx["uid"]):
                raise RuntimeError("Gmail no pudo copiar el correo a Cuarentena_Bot")
        finally:
            try:
                imap.logout()
            except Exception:
                pass
        return "Movido a la carpeta Cuarentena_Bot de tu Gmail."
    if ctx.get("tipo") == "carpeta":
        origen = Path(ctx["ruta"])
        destino = origen.parent / "_cuarentena"
        destino.mkdir(exist_ok=True)
        shutil.move(str(origen), str(destino / origen.name))
        return "Movido a la subcarpeta _cuarentena."
    raise RuntimeError("no sé dónde está guardado este correo")


def ejecutar(accion, entrada):
    """Hace la acción pedida y devuelve el texto del resultado. Lanza excepción si falla."""
    ctx, base = entrada.get("ctx", {}), entrada.get("base") or entrada.get("dominio") or "?"
    demo = ctx.get("demo")
    sim = "(demo) " if demo else ""
    if accion == "b":
        if not demo:
            _agregar_linea("dominios_bloqueados.txt", base)
            detector.DOMINIOS_BLOQUEADOS.add(base)
        return f"🚫 {sim}Dominio bloqueado: {base}. Sus próximos correos se marcarán como PHISHING."
    if accion == "l":
        if not demo:
            _agregar_linea("dominios_confiables.txt", base)
            detector.DOMINIOS_CONFIABLES.add(base)
            _quitar_linea("dominios_bloqueados.txt", base)
            detector.DOMINIOS_BLOQUEADOS.discard(base)
        return (f"✅ {sim}Marcado como legítimo: {base}. El bot lo tendrá en cuenta "
                "(solo cuenta como confiable si el correo pasa DMARC).")
    if accion == "q":
        if demo:
            return "🗑 (demo) Correo enviado a cuarentena."
        return "🗑 " + _cuarentena(ctx)
    raise ValueError("acción desconocida")


def _manejar(cb, token, chat):
    """Procesa el toque de un botón."""
    cid = cb.get("id")
    msg = cb.get("message") or {}
    if str(cb.get("from", {}).get("id")) != chat or str(msg.get("chat", {}).get("id")) != chat:
        _api(token, "answerCallbackQuery", {"callback_query_id": cid, "text": "No autorizado.", "show_alert": True})
        _avisar_ui("⚠️ Un usuario no autorizado intentó usar los botones del bot. Se ignoró.")
        return
    accion, _, aid = str(cb.get("data", "")).partition(":")
    with _candado:
        datos = _leer()
        entrada = datos.get(aid)
        if entrada is None:
            resultado, nuevo = "Esta alerta ya no está disponible.", False
        elif entrada.get("resuelta"):
            resultado, nuevo = f"Ya resolviste esta alerta ({entrada['resuelta']}).", False
        else:
            nuevo = True
            try:
                resultado = ejecutar(accion, entrada)
                entrada["resuelta"] = {"b": "bloqueado", "q": "cuarentena", "l": "legítimo"}.get(accion, accion)
                _guardar(datos)
            except Exception as e:
                resultado, nuevo = f"✖ No se pudo completar: {str(e)[:120]}", False
    _api(token, "answerCallbackQuery", {"callback_query_id": cid, "text": resultado[:190]})
    if nuevo and msg.get("message_id"):
        try:
            _api(token, "editMessageText", {"chat_id": chat, "message_id": msg["message_id"],
                                            "text": (msg.get("text", "") + "\n\n" + resultado)[:4000]})
        except Exception:
            pass
    _avisar_ui("📲 Desde el celular: " + resultado)


# ---------------------------------------------------------------- escucha de botones
def _bucle():
    offset = None
    while not _parar.is_set():
        cred = notificador.credenciales_telegram()
        if not cred:
            _parar.wait(10)
            continue
        token, chat = cred
        try:
            datos = {"timeout": 20}
            if offset is not None:
                datos["offset"] = offset
            for u in _api(token, "getUpdates", datos, timeout=35).get("result", []):
                offset = u["update_id"] + 1
                if u.get("callback_query"):
                    try:
                        _manejar(u["callback_query"], token, chat)
                    except Exception as e:
                        print(f"⚠️  Error al procesar un botón ({type(e).__name__}).")
        except Exception:
            _parar.wait(8)  # sin internet o Telegram caído: reintenta más tarde


def iniciar_escucha():
    """Empieza a escuchar los botones (una sola vez). Se detiene sola al cerrar la aplicación."""
    global _hilo
    if _hilo is not None and _hilo.is_alive():
        return
    _parar.clear()
    _hilo = threading.Thread(target=_bucle, daemon=True)
    _hilo.start()


def detener_escucha():
    _parar.set()
