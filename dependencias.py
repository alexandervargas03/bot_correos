"""
Instala solas las librerías que falten la primera vez que se abre la aplicación.
"""
import importlib
import importlib.util
import subprocess
import sys
import threading
from pathlib import Path

LIBRERIAS = ("openpyxl", "keyring", "reportlab")


def faltantes():
    return [n for n in LIBRERIAS if importlib.util.find_spec(n) is None]


def instalar(nombres):
    """Devuelve '' si todo salió bien, o el motivo del fallo."""
    python = Path(sys.executable)
    if python.name.lower() == "pythonw.exe":
        python = python.with_name("python.exe")
    try:
        r = subprocess.run([str(python), "-m", "pip", "install", *nombres], capture_output=True, text=True,
                           errors="replace", timeout=600,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired) as e:
        return type(e).__name__
    importlib.invalidate_caches()
    return "" if r.returncode == 0 else (r.stderr or r.stdout).strip()[-400:]


def preparar():
    """Muestra un aviso mientras instala. No hace nada si no falta nada o si es el .exe."""
    nombres = faltantes()
    if getattr(sys, "frozen", False) or not nombres:
        return
    import tkinter as tk
    from tkinter import messagebox
    v = tk.Tk()
    v.title("Preparando la aplicación")
    tk.Label(v, padx=30, pady=24, text="Instalando lo que falta (solo esta vez):\n" + ", ".join(nombres)
             + "\n\nNecesita internet y puede tardar un par de minutos.").pack()
    salida = {}
    hilo = threading.Thread(target=lambda: salida.update(error=instalar(nombres)), daemon=True)
    hilo.start()

    def esperar():
        if hilo.is_alive():
            v.after(300, esperar)
        else:
            v.quit()
    esperar()
    v.mainloop()
    if salida.get("error"):
        messagebox.showwarning("Faltan librerías", "No se pudieron instalar. La aplicación se abrirá, pero algunas "
                               "funciones no estarán disponibles.\n\n" + salida["error"])
    v.destroy()
