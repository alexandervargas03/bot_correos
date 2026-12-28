"""
Historial de todos los correos analizados (reportes/historial.jsonl) y estadísticas para el panel.
A diferencia del Excel (4 columnas), aquí queda el detalle: riesgo, señales, tipo de amenaza y acciones del bot.
"""
import json
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

import clasificacion
import detector

DIAS = ["lun", "mar", "mié", "jue", "vie", "sáb", "dom"]


def ruta(base):
    return Path(base) / "reportes" / "historial.jsonl"


def desde_resultado(r):
    """Convierte un resultado del detector en un registro del historial (misma fecha en toda la app)."""
    fecha = r.setdefault("fecha_analisis", f"{datetime.now():%Y-%m-%d %H:%M:%S}")
    claves = list(r.get("claves", []))
    tipos = clasificacion.clasificar(claves)
    acciones = list(r.get("acciones", []))
    return {
        "fecha": fecha, "id": r.get("id", r["archivo"]), "remitente": r["remitente"],
        "nombre": r.get("nombre") or "", "asunto": r["asunto"], "veredicto": r["veredicto"],
        "puntaje": r["puntaje"], "dominio": detector.dominio(r["remitente"]), "claves": claves,
        "hallazgos": list(r["hallazgos"])[:8], "tipos": tipos, "acciones": acciones,
        "contenido": any(a.startswith("Movido") for a in acciones),
        "bloqueado": bool(r.get("dominio_bloqueado_auto")), "nota": r.get("nota", ""),
        "desglose": list(r.get("desglose", [])), "puntaje_bruto": r.get("puntaje_bruto", r["puntaje"]),
        "enlaces": list(r.get("enlaces", []))[:15], "forense": r.get("forense"),
    }


def registrar(resultados, base):
    """Agrega los resultados al historial. Devuelve los registros creados."""
    registros = [desde_resultado(r) for r in resultados]
    if registros:
        destino = ruta(base)
        destino.parent.mkdir(exist_ok=True)
        try:
            with open(destino, "a", encoding="utf-8") as f:
                for reg in registros:
                    f.write(json.dumps(reg, ensure_ascii=False) + "\n")
        except OSError as e:
            print(f"⚠️  No se pudo guardar el historial ({type(e).__name__}).")
    return registros


def cargar(base, maximo=1000):
    destino = ruta(base)
    if not destino.exists():
        return []
    registros = []
    try:
        for linea in destino.read_text(encoding="utf-8").splitlines():
            try:
                d = json.loads(linea)
            except ValueError:
                continue
            if d.get("veredicto"):
                registros.append(d)
    except OSError:
        return []
    return registros[-maximo:]


# ---------------------------------------------------------------- estadísticas
def _fecha(reg):
    try:
        return datetime.strptime(str(reg.get("fecha", ""))[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def resumen(registros):
    cuenta = Counter(r["veredicto"] for r in registros)
    return {"total": len(registros), "phishing": cuenta["PHISHING"], "sospechoso": cuenta["SOSPECHOSO"],
            "legitimo": cuenta["LEGÍTIMO"], "contenidos": sum(1 for r in registros if r.get("contenido")),
            "bloqueados": len({r["dominio"] for r in registros if r.get("bloqueado")})}


def por_dia(registros, dias=7, hoy=None):
    """Correos por día y veredicto en los últimos `dias` días (el último es hoy)."""
    hoy = hoy or datetime.now().date()
    filas = []
    for i in range(dias - 1, -1, -1):
        d = hoy - timedelta(days=i)
        filas.append({"dia": d, "etiqueta": f"{DIAS[d.weekday()]} {d.day}",
                      "legitimo": 0, "sospechoso": 0, "phishing": 0})
    indice = {f["dia"]: f for f in filas}
    for r in registros:
        f = indice.get(_fecha(r))
        if f:
            f[{"PHISHING": "phishing", "SOSPECHOSO": "sospechoso"}.get(r["veredicto"], "legitimo")] += 1
    return filas


def top_dominios(registros, n=5):
    """Dominios con más correos de riesgo: [(dominio, cantidad, riesgo máximo)]."""
    cuenta, maximo = Counter(), {}
    for r in registros:
        if r["veredicto"] != "LEGÍTIMO" and r.get("dominio"):
            cuenta[r["dominio"]] += 1
            maximo[r["dominio"]] = max(maximo.get(r["dominio"], 0), r["puntaje"] or 0)  # los de versiones viejas no tienen puntaje
    return [(d, c, maximo[d]) for d, c in cuenta.most_common(n)]


def por_tipo(registros, n=6):
    """Tipos de amenaza más frecuentes: [(nombre, icono, mitre, cantidad)]."""
    cuenta, meta = Counter(), {}
    for r in registros:
        if r["veredicto"] == "LEGÍTIMO":
            continue
        for t in r.get("tipos", []):
            cuenta[t["nombre"]] += 1
            meta[t["nombre"]] = (t.get("icono", ""), t.get("mitre", ""))
    return [(nom, meta[nom][0], meta[nom][1], c) for nom, c in cuenta.most_common(n)]
