#!/usr/bin/env python3
"""
Asistente de configuración del bot (se ejecuta una sola vez).
  python configurar.py            -> configura Gmail y Telegram
  python configurar.py --probar   -> envía un mensaje de prueba a Telegram
Requiere:  pip install keyring   (en Anaconda normalmente ya viene instalado)
"""
import argparse
import getpass
import sys

import configuracion
import notificador


def probar():
    cred = notificador.credenciales_telegram()
    if not cred:
        sys.exit("Telegram no está configurado. Ejecuta:  python configurar.py")
    try:
        ok = notificador.enviar_telegram(cred[0], cred[1], "✅ Prueba del bot de correos: las notificaciones funcionan.")
    except Exception as e:
        sys.exit(f"No se pudo enviar el mensaje ({notificador.describir_error(e)}).")
    print("Mensaje de prueba enviado. Revisa tu Telegram." if ok else "Telegram rechazó el mensaje.")


def pedir_token():
    """Pide el token y lo comprueba con Telegram. Si falla, reintenta mostrando lo que se pega."""
    visible = False
    for _ in range(3):
        if visible:
            crudo = input("Token del bot (esta vez se verá al pegarlo): ")
        else:
            crudo = getpass.getpass("Token del bot (no se ve al escribir): ")
        token = notificador.limpiar_token(crudo)
        if not notificador.FORMATO_TOKEN.match(token):
            print("Ese texto no parece un token. Debe verse así: 123456789:AAH... (números, dos puntos y letras).")
        else:
            try:
                print(f"Token válido: es el bot @{notificador.validar_token(token)}")
                return token
            except Exception as e:
                print(f"Telegram rechazó el token ({notificador.describir_error(e)}).")
        visible = True  # pegar en una casilla oculta falla a veces en Windows
    return None


def main():
    ap = argparse.ArgumentParser(description="Configura el bot de correos")
    ap.add_argument("--probar", action="store_true", help="Solo envía un mensaje de prueba a Telegram")
    if ap.parse_args().probar:
        return probar()

    cfg = configuracion.cargar()
    print("=== Configuración del bot de correos ===\n")

    # --- Gmail ---
    actual = cfg.get("usuario", "")
    usuario = input(f"Tu correo de Gmail{f' [{actual}]' if actual else ''}: ").strip() or actual
    if not usuario:
        sys.exit("Falta el correo.")
    clave = getpass.getpass("Contraseña de aplicación de Google (Enter para conservar la guardada): ")
    try:
        if clave:
            configuracion.guardar_secreto(f"gmail:{usuario}", clave.replace(" ", ""))
        elif not configuracion.obtener_secreto(f"gmail:{usuario}"):
            sys.exit("Aún no hay contraseña guardada para ese correo.")
    except RuntimeError as e:
        sys.exit(str(e))
    cfg.update({"usuario": usuario, "proveedor": "gmail"})

    # --- Telegram ---
    if input("\n¿Configurar notificaciones por Telegram? (s/n): ").strip().lower().startswith("s"):
        print("\n1) En Telegram busca @BotFather, escribe /newbot y sigue los pasos.")
        print("2) BotFather te dará un token. Cópialo (sin la palabra 'bot' delante).")
        token = pedir_token()
        if not token:
            print("No se pudo validar el token. Telegram quedó sin configurar; vuelve a ejecutar este asistente.")
        else:
            configuracion.guardar_secreto("telegram_token", token)
            print("\n3) Abre TU bot en Telegram, pulsa Iniciar/Start y envíale un mensaje (por ejemplo 'hola').")
            chat_id = None
            for _ in range(3):
                resp = input("Cuando lo hayas enviado pulsa Enter (o escribe tu chat id si lo conoces): ").strip()
                if resp.lstrip("-").isdigit():
                    chat_id = resp
                    break
                try:
                    chat_id = notificador.obtener_chat_id(token)
                except Exception as e:
                    print(f"No pude consultar Telegram ({notificador.describir_error(e)}).")
                if chat_id:
                    break
                print("Aún no veo ningún mensaje en tu bot.")
            if chat_id:
                cfg["telegram_chat_id"] = str(chat_id)
                configuracion.guardar(cfg)
                probar()
            else:
                print("Telegram quedó sin configurar (falta el chat id).")

    configuracion.guardar(cfg)
    print("\nListo. Configuración guardada en config.json (las contraseñas están en el "
          "Administrador de credenciales de Windows).")
    print("Siguiente paso:  python instalar_tarea.py")


if __name__ == "__main__":
    main()
