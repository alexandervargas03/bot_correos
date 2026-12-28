"""
Limpieza de resultados para volver a probar con otros correos.
No borra nada: mueve los reportes y la cuarentena a reportes/archivo/<fecha_hora>/ y reinicia
la memoria de "último correo revisado", de modo que la próxima revisión empiece de cero.
"""
import shutil
from datetime import datetime

ARCHIVOS = ("reporte_correos.xlsx", "reporte.json", "reporte.md", "alertas.log", "excel_pendiente.jsonl",
            "historial.jsonl", "incidentes.jsonl",
            "acciones_panel.jsonl")


class ErrorLimpieza(Exception):
    pass


def archivar_y_limpiar(base):
    """Devuelve la carpeta donde quedó el archivo, o None si no había nada que guardar."""
    reportes = base / "reportes"
    destino = reportes / "archivo" / datetime.now().strftime("%Y-%m-%d_%H%M%S")
    try:
        for nombre in ARCHIVOS:  # el Excel va primero: si está abierto, falla antes de mover nada más
            origen = reportes / nombre
            if origen.exists():
                destino.mkdir(parents=True, exist_ok=True)
                shutil.move(str(origen), str(destino / nombre))
        cuarentena = base / "cuarentena"
        if cuarentena.exists() and any(cuarentena.iterdir()):
            destino.mkdir(parents=True, exist_ok=True)
            shutil.move(str(cuarentena), str(destino / "cuarentena"))
    except PermissionError:
        raise ErrorLimpieza("No se pudo mover un archivo porque está abierto. Cierra el Excel e inténtalo de nuevo.")
    estado = base / "estado_vigilancia.json"
    if estado.exists():
        estado.unlink()
    return destino if destino.exists() else None
