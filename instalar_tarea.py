#!/usr/bin/env python3
"""
Instala (o quita) el bot como TAREA PROGRAMADA de Windows: se ejecuta solo cada X minutos,
sin ventana de terminal (usa pythonw.exe) y aunque no abras VS Code.

  python instalar_tarea.py                 -> instala, revisando cada 5 minutos
  python instalar_tarea.py --minutos 10    -> cada 10 minutos
  python instalar_tarea.py --estado        -> muestra la última y la próxima ejecución
  python instalar_tarea.py --desinstalar   -> elimina la tarea
  python instalar_tarea.py --mostrar       -> solo muestra el comando, sin ejecutarlo
Antes inicia sesión en la aplicación (app.py) o ejecuta una vez:  python configurar.py
"""
import argparse
import subprocess
import sys
from pathlib import Path

import configuracion
import google_oauth

TAREA = "BotCorreos"


def comando_instalar(pythonw, script, carpeta, minutos):
    q = lambda s: str(s).replace("'", "''")
    limite = max(30, minutos * 60 - 30)  # segundos máximos por ejecución (menos que el intervalo)
    argumentos = f'"{q(script)}" --tarea' if script else "--tarea"  # sin script: es el .exe
    return (
        f"$a = New-ScheduledTaskAction -Execute '{q(pythonw)}' "
        f"-Argument '{argumentos}' -WorkingDirectory '{q(carpeta)}'; "
        f"$t = New-ScheduledTaskTrigger -Once -At (Get-Date) "
        f"-RepetitionInterval (New-TimeSpan -Minutes {minutos}) -RepetitionDuration (New-TimeSpan -Days 3650); "
        "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
        f"-StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Seconds {limite}); "
        f"Register-ScheduledTask -TaskName '{TAREA}' -Action $a -Trigger $t -Settings $s "
        "-Description 'Bot detector de correos sospechosos' -Force | Out-Null; "
        f"Start-ScheduledTask -TaskName '{TAREA}'"
    )


def powershell(cmd):
    return subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
                          capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser(description="Instala el bot como tarea programada de Windows")
    ap.add_argument("--minutos", type=int, default=5, help="Cada cuántos minutos revisar (por defecto 5)")
    ap.add_argument("--desinstalar", action="store_true")
    ap.add_argument("--estado", action="store_true")
    ap.add_argument("--mostrar", action="store_true", help="Muestra el comando de PowerShell y no lo ejecuta")
    args = ap.parse_args()
    minutos = max(1, args.minutos)

    carpeta = Path(__file__).resolve().parent
    script = carpeta / "app.py"
    pythonw = Path(sys.executable).with_name("pythonw.exe")

    if args.desinstalar:
        cmd = f"Unregister-ScheduledTask -TaskName '{TAREA}' -Confirm:$false"
    elif args.estado:
        cmd = (f"Get-ScheduledTaskInfo -TaskName '{TAREA}' | "
               "Format-List LastRunTime,LastTaskResult,NextRunTime")
    else:
        if not args.mostrar:
            cfg = configuracion.cargar()
            usuario = cfg.get("usuario")
            listo = usuario and (configuracion.obtener_secreto(f"gmail:{usuario}") or
                                 (cfg.get("autenticacion") == "oauth" and google_oauth.sesion_guardada(usuario)))
            if not listo:
                sys.exit("Primero inicia sesión en la aplicación (app.py) o ejecuta:  python configurar.py")
            if not pythonw.exists():
                print("⚠️  No encontré pythonw.exe; se usará python.exe y aparecerá una ventana breve.")
                pythonw = Path(sys.executable)
        cmd = comando_instalar(pythonw, script, carpeta, minutos)

    if args.mostrar:
        print(cmd)
        return
    if sys.platform != "win32":
        sys.exit("Este comando solo funciona en Windows.")
    r = powershell(cmd)
    if r.returncode != 0:
        sys.exit(f"No se pudo completar la operación:\n{(r.stderr or r.stdout).strip()}")
    if args.desinstalar:
        print("Tarea eliminada.")
    elif args.estado:
        print(r.stdout.strip() or "La tarea no está instalada.")
    else:
        print(f"Tarea '{TAREA}' instalada: revisa tu correo cada {minutos} minuto(s), sin terminal.")
        print("Se ejecuta mientras tu sesión de Windows esté iniciada. Registro en reportes/bot.log")


if __name__ == "__main__":
    main()
