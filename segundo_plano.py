"""
«Seguir revisando aunque cierre la aplicación»: crea o quita la tarea programada de Windows desde la
propia ventana, sin abrir ninguna terminal. La tarea ejecuta la aplicación con --tarea.
"""
import os
import subprocess
import sys
from pathlib import Path

import instalar_tarea

_SIN_VENTANA = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def disponible():
    return os.name == "nt"


def _ejecutar(args):
    return subprocess.run(args, capture_output=True, text=True, errors="replace", creationflags=_SIN_VENTANA)


def _powershell(comando):
    r = _ejecutar(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", comando])
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout or "").strip()[:300] or "Windows no aceptó la orden.")


def destino():
    """(programa, script o None, carpeta de trabajo)"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable), None, Path(sys.executable).parent
    py = Path(sys.executable)
    pythonw = py.with_name("pythonw.exe")
    app = Path(__file__).resolve().with_name("app.py")
    return (pythonw if pythonw.exists() else py), app, app.parent


def activa():
    return disponible() and _ejecutar(["schtasks", "/Query", "/TN", instalar_tarea.TAREA]).returncode == 0


def activar(minutos):
    programa, script, carpeta = destino()
    _powershell(instalar_tarea.comando_instalar(programa, script, carpeta, max(1, int(minutos))))


def desactivar():
    if activa():
        _powershell(f"Unregister-ScheduledTask -TaskName '{instalar_tarea.TAREA}' -Confirm:$false")
