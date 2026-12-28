"""
Abrir la aplicación automáticamente al iniciar Windows (minimizada), con un acceso directo en la
carpeta «Inicio» del usuario. No necesita permisos de administrador.
"""
import os
import subprocess
import sys
from pathlib import Path

NOMBRE = "Bot de correos.lnk"


def _carpeta_inicio():
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return None
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def _destino():
    """(programa, argumentos, carpeta de trabajo) con los que se abre la aplicación."""
    if getattr(sys, "frozen", False):  # empaquetada como .exe
        return sys.executable, "--minimizado", str(Path(sys.executable).parent)
    py = Path(sys.executable)
    pythonw = py.with_name("pythonw.exe")  # sin ventana de terminal
    app = Path(__file__).resolve().with_name("app.py")
    return str(pythonw if pythonw.exists() else py), f'"{app}" --minimizado', str(app.parent)


def comando_powershell(lnk):
    q = lambda s: str(s).replace("'", "''")
    programa, argumentos, carpeta = _destino()
    return ("$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{lnk}'); "
            "$s.TargetPath = '{prog}'; $s.Arguments = '{args}'; $s.WorkingDirectory = '{dir}'; "
            "$s.WindowStyle = 7; $s.Description = 'Bot detector de correos sospechosos'; $s.Save()"
            ).format(lnk=q(lnk), prog=q(programa), args=q(argumentos), dir=q(carpeta))


def activo():
    carpeta = _carpeta_inicio()
    return bool(carpeta and (carpeta / NOMBRE).exists())


def activar():
    carpeta = _carpeta_inicio()
    if os.name != "nt" or carpeta is None:
        raise RuntimeError("Esta opción solo está disponible en Windows.")
    carpeta.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                        comando_powershell(carpeta / NOMBRE)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip() or "No se pudo crear el acceso directo.")


def desactivar():
    carpeta = _carpeta_inicio()
    if carpeta and (carpeta / NOMBRE).exists():
        (carpeta / NOMBRE).unlink()
