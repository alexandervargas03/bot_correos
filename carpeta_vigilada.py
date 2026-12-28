"""
Modo sin cuenta de Google: vigila una carpeta y analiza cada correo nuevo (.eml) que aparezca en ella.
Sirve para monitorear sin iniciar sesión en ningún sitio: basta con guardar o arrastrar los correos
(en Gmail: «Descargar mensaje»; en Outlook y Thunderbird: «Guardar como .eml») a esa carpeta.
"""
import time
from pathlib import Path

import detector


def _firma(ruta):
    st = ruta.stat()
    return f"{ruta.name}|{st.st_size}|{int(st.st_mtime)}"


def revisar(carpeta, estado, base, cantidad=200, espera=2.0):
    """Analiza los .eml que aún no se revisaron. `estado` recuerda lo ya visto (dict, se modifica).
    Devuelve (resultados, es_la_primera_vez). Ignora archivos que se modificaron hace menos de `espera`
    segundos (todavía se están copiando); se toman en la próxima revisión."""
    carpeta = Path(carpeta)
    if not carpeta.is_dir():
        raise FileNotFoundError(f"La carpeta vigilada no existe: {carpeta}")
    clave = f"carpeta:{carpeta}"
    inicial = clave not in estado
    vistos = set(estado.get(clave, []))
    ahora = time.time()
    archivos = sorted((p for p in carpeta.iterdir() if p.is_file() and p.suffix.lower() == ".eml"),
                      key=lambda p: p.stat().st_mtime)
    pendientes = [(p, _firma(p)) for p in archivos
                  if _firma(p) not in vistos and ahora - p.stat().st_mtime >= espera][-cantidad:]
    if pendientes:
        print(f"Revisando {len(pendientes)} correo(s) de la carpeta {carpeta.name}...")
    resultados = []
    for ruta, firma in pendientes:
        vistos.add(firma)
        try:
            r = detector.analizar(ruta)
        except Exception as e:
            print(f"⚠️  No se pudo analizar {ruta.name}: {e}")
            continue
        r["id"] = firma
        detector.responder(r, ruta, base / "cuarentena")  # copia de evidencia si no es legítimo
        resultados.append(r)
        detector.imprimir(r)
    estado[clave] = sorted(vistos)
    return resultados, inicial
