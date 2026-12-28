"""
Perfil de comportamiento del remitente (el bot «aprende» de tu propio historial).

Usa reportes/historial.jsonl: solo cuentan los correos que el bot ya clasificó como LEGÍTIMOS. Con eso sabe
  · si es la PRIMERA vez que escribe esta dirección, y
  · si el NOMBRE VISIBLE es el de un contacto conocido, pero ahora llega desde OTRO dominio
    (típico del fraude «soy tu proveedor/jefe, este es mi correo nuevo»).
Todo se calcula en tu equipo; no se envía nada a internet.
"""
import json
import re
import unicodedata
from pathlib import Path

import configuracion

BASE = None  # para pruebas: carpeta con reportes/historial.jsonl (si es None se usa la del bot)
_cache = {"clave": None, "datos": None}


def _norm_nombre(nombre):
    s = unicodedata.normalize("NFKD", str(nombre or "")).encode("ascii", "ignore").decode().lower()
    return " ".join(re.findall(r"[a-z]+", s))


def _dominio_base(correo):
    host = correo.rsplit("@", 1)[-1].lower().strip(" <>") if "@" in correo else ""
    partes = host.split(".")
    if len(partes) >= 3 and len(partes[-1]) == 2 and partes[-2] in {"com", "org", "gob", "edu", "net"}:
        return ".".join(partes[-3:])
    return ".".join(partes[-2:]) if len(partes) >= 2 else host


def _conocidos():
    """{'direcciones': {correo: n}, 'nombres': {nombre normalizado: {dominio base}}} de correos legítimos."""
    ruta = Path(BASE or configuracion.BASE) / "reportes" / "historial.jsonl"
    try:
        est = ruta.stat()
        clave = (str(ruta), est.st_mtime_ns, est.st_size)
    except OSError:
        return {"direcciones": {}, "nombres": {}}
    if _cache["clave"] == clave:
        return _cache["datos"]
    direcciones, nombres = {}, {}
    try:
        for linea in ruta.read_text(encoding="utf-8").splitlines():
            try:
                r = json.loads(linea)
            except ValueError:
                continue
            if r.get("veredicto") != "LEGÍTIMO" or not r.get("remitente"):
                continue
            dir_ = r["remitente"].lower()
            direcciones[dir_] = direcciones.get(dir_, 0) + 1
            nom = _norm_nombre(r.get("nombre"))
            if len(nom.split()) >= 2 and len(nom) >= 6:  # nombres de persona o empresa, no «info» o «ventas»
                nombres.setdefault(nom, set()).add(_dominio_base(dir_))
    except OSError:
        pass
    _cache.update(clave=clave, datos={"direcciones": direcciones, "nombres": nombres})
    return _cache["datos"]


def evaluar(nombre, remitente):
    """{'previos': n, 'primer_contacto': bool, 'nombre_conocido_en': [dominios]}"""
    datos = _conocidos()
    remitente = (remitente or "").lower()
    previos = datos["direcciones"].get(remitente, 0)
    otros = []
    nom = _norm_nombre(nombre)
    if nom in datos["nombres"] and remitente:
        base = _dominio_base(remitente)
        if base not in datos["nombres"][nom]:
            otros = sorted(datos["nombres"][nom])
    return {"previos": previos, "primer_contacto": previos == 0, "nombre_conocido_en": otros}
