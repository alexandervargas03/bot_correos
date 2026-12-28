#!/usr/bin/env python3
"""
Envía a TU PROPIO correo un mensaje de prueba que parece sospechoso, para comprobar el bot.
Los enlaces apuntan a una IP privada y a un dominio inventado: no llevan a ningún sitio real.
Solo se envía a tu propio correo (el que configuraste con configurar.py).

  python enviar_prueba.py                    -> tipo phishing (el bot debe marcarlo como PHISHING)
  python enviar_prueba.py --tipo sospechoso  -> el bot debe marcarlo como SOSPECHOSO
  python enviar_prueba.py --tipo adjunto     -> correo con un adjunto .html de riesgo (SOSPECHOSO)
"""
import argparse
import imaplib
import smtplib
import sys
import time
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

import configuracion
import google_oauth

AVISO = "Este es un correo de PRUEBA para el bot detector. No hagas clic en los enlaces."


def construir_mensaje(tipo, usuario):
    msg = EmailMessage()
    msg["To"] = usuario  # siempre a tu propio correo
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid()
    if tipo == "phishing":
        msg["From"] = formataddr(("BCP Seguridad www.bcp.com.pe", usuario))
        msg["Reply-To"] = "soporte@correo-gratis.top"
        msg["Subject"] = "URGENTE: su cuenta será bloqueada en 24 horas [PRUEBA DEL BOT]"
        msg.set_content(f"{AVISO}\n\nEstimado cliente, su cuenta ha sido suspendida. Verifique "
                        "inmediatamente su clave y tarjeta en: http://bcp-seguridad-peru.xyz/verificar")
        msg.add_alternative(
            f"<html><body><p>{AVISO}</p><p>Estimado cliente, su cuenta ha sido suspendida. "
            "Verifique inmediatamente su clave y tarjeta.</p>"
            '<p><a href="http://192.168.45.10/login">www.bcp.com.pe/ingresar</a></p>'
            "<p>Enlace alterno: http://bcp-seguridad-peru.xyz/verificar</p></body></html>",
            subtype="html")
    elif tipo == "sospechoso":
        msg["From"] = formataddr(("Soporte", usuario))
        msg["Subject"] = "Verifica tu cuenta [PRUEBA DEL BOT]"
        msg.set_content(f"{AVISO}\n\nHola, es urgente que verifiques tu contraseña aquí: "
                        "http://192.168.45.10/login")
    elif tipo == "adjunto":
        msg["From"] = formataddr(("Facturación", usuario))
        msg["Subject"] = "Factura pendiente [PRUEBA DEL BOT]"
        msg.set_content(f"{AVISO}\n\nAdjuntamos su factura. Ábrala hoy, es urgente.")
        msg.add_attachment(b"<html><body>Archivo de prueba inofensivo.</body></html>",
                           maintype="text", subtype="html", filename="factura_noviembre.html")
    else:
        raise ValueError(f"tipo desconocido: {tipo}")
    return msg


class ErrorEnvio(Exception):
    """Error con un mensaje claro para mostrar a la persona."""


def _por_smtp(cfg, usuario, msg):
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as smtp:
        smtp.ehlo()  # obligatorio antes de autenticarse (sin esto Gmail responde 530 Authentication Required)
        if cfg.get("autenticacion") == "oauth":
            token = google_oauth.obtener_access_token(usuario)
            cadena = f"user={usuario}\x01auth=Bearer {token}\x01\x01"
            codigo, respuesta = smtp.auth("XOAUTH2", lambda challenge=None: cadena)
            if codigo != 235:
                raise smtplib.SMTPAuthenticationError(codigo, respuesta)
        else:
            clave = configuracion.obtener_secreto(f"gmail:{usuario}")
            if not clave:
                raise ErrorEnvio("No hay contraseña guardada. Inicia sesión con Google en la aplicación.")
            smtp.login(usuario, clave)
        smtp.send_message(msg)


def _por_imap(cfg, usuario, msg):
    """Plan B: deja el mensaje directamente en la Bandeja de entrada (puerto 993, el mismo que usa el bot).
    Sirve cuando la red bloquea el envío por SMTP, algo común en redes de universidades."""
    imap = imaplib.IMAP4_SSL("imap.gmail.com", 993)
    try:
        if cfg.get("autenticacion") == "oauth":
            token = google_oauth.obtener_access_token(usuario)
            cadena = f"user={usuario}\x01auth=Bearer {token}\x01\x01".encode()
            imap.authenticate("XOAUTH2", lambda _: cadena)
        else:
            clave = configuracion.obtener_secreto(f"gmail:{usuario}")
            if not clave:
                raise ErrorEnvio("No hay contraseña guardada. Inicia sesión con Google en la aplicación.")
            imap.login(usuario, clave)
        estado, _ = imap.append("INBOX", None, imaplib.Time2Internaldate(time.time()), msg.as_bytes())
        if estado != "OK":
            raise imaplib.IMAP4.error("Gmail no aceptó el mensaje en la Bandeja de entrada")
    finally:
        try:
            imap.logout()
        except Exception:
            pass


def enviar(tipo):
    """Envía el correo de prueba a la propia cuenta configurada.
    Devuelve (correo_de_destino, método) con método "smtp" (enviado) o "imap" (dejado en la bandeja)."""
    cfg = configuracion.cargar()
    usuario = cfg.get("usuario")
    if not usuario:
        raise ErrorEnvio("Primero inicia sesión con Google en la aplicación.")
    msg = construir_mensaje(tipo, usuario)
    try:
        _por_smtp(cfg, usuario, msg)
        return usuario, "smtp"
    except google_oauth.ErrorOAuth as e:
        raise ErrorEnvio(str(e))
    except (smtplib.SMTPException, OSError) as e:
        motivo_smtp = f"{type(e).__name__}: {str(e)[:120]}"
    try:
        _por_imap(cfg, usuario, msg)
        return usuario, "imap"
    except google_oauth.ErrorOAuth as e:
        raise ErrorEnvio(str(e))
    except (imaplib.IMAP4.error, OSError) as e:
        raise ErrorEnvio(f"No se pudo enviar por SMTP ({motivo_smtp}) ni dejar el correo por IMAP "
                         f"({type(e).__name__}: {str(e)[:120]}). Revisa tu conexión y vuelve a iniciar sesión.")


def main():
    ap = argparse.ArgumentParser(description="Envía un correo de prueba sospechoso a tu propio buzón")
    ap.add_argument("--tipo", choices=["phishing", "sospechoso", "adjunto"], default="phishing")
    args = ap.parse_args()
    try:
        usuario, metodo = enviar(args.tipo)
    except ErrorEnvio as e:
        sys.exit(str(e))
    print(f"Correo de prueba '{args.tipo}' " +
          (f"enviado a {usuario}." if metodo == "smtp" else
           f"dejado directamente en la Bandeja de entrada de {usuario} (el envío por SMTP no estuvo disponible)."))
    print("Revisa tu Bandeja de entrada (si no aparece, mira Spam) y pulsa «Revisar ahora» en la aplicación,")
    print("o ejecuta:  python bot_imap.py --tarea")


if __name__ == "__main__":
    main()
