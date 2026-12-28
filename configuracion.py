"""
Configuración del bot.
- Datos NO secretos (tu correo, chat id de Telegram) -> config.json
- Secretos (token de Telegram, sesión de Google, contraseña de aplicación) -> Administrador de
  credenciales de Windows, mediante la librería keyring. Nunca se escriben en un archivo de texto.
"""
import json
import os
import sys
from pathlib import Path

# Carpeta donde viven config.json, reportes/, etc. Si el bot está empaquetado como .exe,
# es la carpeta del ejecutable.
BASE = (Path(sys.executable).resolve().parent if getattr(sys, "frozen", False)
        else Path(__file__).resolve().parent)
RUTA_CONFIG = BASE / "config.json"
SERVICIO = "bot_correos"


def cargar():
    try:
        return json.loads(RUTA_CONFIG.read_text(encoding="utf-8"))
    except Exception:
        return {}


def guardar(cfg):
    RUTA_CONFIG.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")


def actualizar(**campos):
    cfg = cargar()
    cfg.update(campos)
    guardar(cfg)
    return cfg


def _keyring():
    try:
        import keyring
        return keyring
    except ImportError:
        return None


def guardar_secreto(nombre, valor):
    k = _keyring()
    if k is None:
        raise RuntimeError("Falta la librería keyring. Cierra y vuelve a abrir la aplicación con internet para instalarla.")
    k.set_password(SERVICIO, nombre, valor)


def obtener_secreto(nombre):
    """Busca el secreto en variables de entorno (opcional) y luego en el Administrador de credenciales."""
    if nombre == "telegram_token" and os.environ.get("TELEGRAM_TOKEN"):
        return os.environ["TELEGRAM_TOKEN"]
    if nombre.startswith("gmail:") and os.environ.get("BOT_CLAVE"):
        return os.environ["BOT_CLAVE"]
    k = _keyring()
    if k is None:
        return None
    try:
        return k.get_password(SERVICIO, nombre)
    except Exception:
        return None


def eliminar_secreto(nombre):
    k = _keyring()
    if k is None:
        return
    try:
        k.delete_password(SERVICIO, nombre)
    except Exception:
        pass
