"""
Notificaciones por Telegram (usa solo la biblioteca estándar).

Cómo se configura: python configurar.py   (guarda el token en el Administrador de credenciales).
Privacidad: el mensaje incluye remitente, asunto y motivos de la alerta, y viaja por los
servidores de Telegram.
"""
import json
import os
import re
import urllib.error
import urllib.request

import configuracion

ICONOS = {"PHISHING": "🔴", "SOSPECHOSO": "🟠"}
FORMATO_TOKEN = re.compile(r"^\d{6,}:[A-Za-z0-9_-]{20,}$")  # ej. 123456789:AAH...


def _sin_token(texto):
    """Nunca mostrar el token en pantalla ni en los registros."""
    return re.sub(r"bot\d+:[A-Za-z0-9_-]+", "bot***", str(texto))


def describir_error(e):
    """Explica el error de Telegram usando lo que Telegram responde, sin mostrar el token."""
    if isinstance(e, urllib.error.HTTPError):
        try:
            detalle = json.loads(e.read().decode("utf-8")).get("description", "")
        except Exception:
            detalle = ""
        pistas = {401: "el token es inválido",
                  404: "el token es inválido o está mal copiado",
                  400: "revisa el chat id y que hayas pulsado Iniciar/Start en tu bot",
                  403: "abre tu bot en Telegram y pulsa Iniciar/Start; si lo bloqueaste, desbloquéalo",
                  429: "demasiadas solicitudes, espera un momento"}
        texto = f"HTTP {e.code}"
        if e.code in pistas:
            texto += f": {pistas[e.code]}"
        if detalle:
            texto += f" (Telegram dice: {detalle})"
        return _sin_token(texto)
    if isinstance(e, urllib.error.URLError):
        return _sin_token(f"no se pudo conectar a Telegram ({e.reason}). Revisa tu internet, el proxy o "
                          "si la red (por ejemplo la de la universidad) bloquea Telegram")
    return _sin_token(f"{type(e).__name__}: {str(e)[:120]}")


def limpiar_token(texto):
    """Quita espacios, comillas y el prefijo 'bot' que a veces se pega por error."""
    t = (texto or "").strip().strip("\"'")
    if t.lower().startswith("bot") and ":" in t:
        t = t[3:]
    return t


def validar_token(token):
    """Pregunta a Telegram quién es el bot. Devuelve su @usuario o lanza un error."""
    with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/getMe", timeout=15) as resp:
        datos = json.loads(resp.read().decode("utf-8"))
    if not datos.get("ok"):
        raise ValueError("respuesta no válida")
    return datos["result"].get("username", "")


def credenciales_telegram():
    cfg = configuracion.cargar()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID") or cfg.get("telegram_chat_id")
    token = configuracion.obtener_secreto("telegram_token")
    return (token, str(chat_id)) if token and chat_id else None


def _corto(texto, n):
    texto = " ".join(str(texto or "").split())
    return texto if len(texto) <= n else texto[: n - 1] + "…"


def armar_mensaje(malos, maximo=8, total=None, inicial=False):
    phishing = sum(r["veredicto"] == "PHISHING" for r in malos)
    titulo = "🛡 Revisión inicial del buzón" if inicial else "🛡 Alerta de seguridad de correo"
    lineas = [titulo, "━━━━━━━━━━━━━━━━━━"]
    lineas.append(f"Se detectaron {len(malos)} correo(s) de riesgo"
                  + (f" entre {total} revisado(s)." if total else "."))
    lineas.append(f"🔴 Phishing: {phishing}   🟠 Sospechosos: {len(malos) - phishing}")
    for n, r in enumerate(malos[:maximo], 1):
        lineas.append("")
        lineas.append(f"{n}. {ICONOS.get(r['veredicto'], '⚠️')} {r['veredicto']} · riesgo {r['puntaje']}/100")
        lineas.append(f"   De: {_corto(r['remitente'], 80)}")
        lineas.append(f"   Asunto: {_corto(r['asunto'], 80)}")
        if r["hallazgos"]:
            lineas.append("   Motivo: " + "; ".join(_corto(h, 90) for h in r["hallazgos"][:2]))
        if r.get("accion_automatica") and r["accion_automatica"] != "Ninguna":
            lineas.append("   🤖 Acción automática: " + _corto(r["accion_automatica"], 110))
    if len(malos) > maximo:
        lineas.append(f"\n… y {len(malos) - maximo} más. Revisa reportes/reporte_correos.xlsx")
    lineas.append("")
    lineas.append("Recomendación: no abras enlaces ni adjuntos de estos correos.")
    if any(r.get("dominio_bloqueado_auto") for r in malos):
        lineas.append("Si un bloqueo fue un error, toca «Es legítimo» en el mensaje de ese correo.")
    return "\n".join(lineas)


def enviar_telegram(token, chat_id, texto):
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    datos = json.dumps({"chat_id": chat_id, "text": texto[:4000]}).encode("utf-8")
    req = urllib.request.Request(url, data=datos, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return bool(json.loads(resp.read().decode("utf-8")).get("ok"))


def notificar(malos, total=None, inicial=False):
    """Envía el aviso si Telegram está configurado. Nunca interrumpe al bot si falla."""
    if not malos:
        return False
    cred = credenciales_telegram()
    if not cred:
        print("⚠️  Hay correos sospechosos, pero Telegram no está configurado (pestaña Configuración).")
        return False
    try:
        ok = enviar_telegram(cred[0], cred[1], armar_mensaje(malos, total=total, inicial=inicial))
    except Exception as e:  # sin internet, token inválido, etc. (no se imprime la URL: lleva el token)
        print(f"⚠️  No se pudo enviar la notificación a Telegram ({describir_error(e)}).")
        return False
    print("📨 Alerta enviada a Telegram." if ok else "⚠️  Telegram rechazó el mensaje.")
    if ok:  # además, alertas con botones para actuar desde el celular (bloquear, cuarentena, legítimo)
        try:
            import respuesta_telegram
            respuesta_telegram.enviar_acciones(malos)
        except Exception as e:
            print(f"⚠️  No se pudieron enviar los botones de acción ({type(e).__name__}).")
    return ok


def avisar(texto):
    """Envía un mensaje de texto cualquiera por Telegram (si está configurado). Nunca interrumpe al bot."""
    cred = credenciales_telegram()
    if not cred:
        return False
    try:
        return enviar_telegram(cred[0], cred[1], texto)
    except Exception as e:
        print(f"⚠️  No se pudo enviar el aviso a Telegram ({describir_error(e)}).")
        return False


def obtener_chat_id(token):
    """Devuelve el chat id del último mensaje que le escribiste al bot de Telegram."""
    url = f"https://api.telegram.org/bot{token}/getUpdates"
    with urllib.request.urlopen(url, timeout=15) as resp:
        datos = json.loads(resp.read().decode("utf-8"))
    for u in reversed(datos.get("result", [])):
        msg = u.get("message") or u.get("edited_message") or u.get("channel_post")
        if msg and "chat" in msg:
            return msg["chat"]["id"]
    return None
