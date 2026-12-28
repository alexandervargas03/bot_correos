"""
Prueba el panel dentro de la aplicación: lista los correos en riesgo y ejecuta los botones.
Trabaja en una carpeta temporal, así que no toca tu configuración ni tus reportes.
Uso:  python test_panel_simulado.py
"""
import json
import shutil
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import configuracion

AQUI = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp())
configuracion.BASE = TMP
configuracion.RUTA_CONFIG = TMP / "config.json"
shutil.copytree(AQUI / "correos_prueba", TMP / "correos_prueba")
buzon = TMP / "buzon"
shutil.copytree(AQUI / "correos_prueba", buzon)
configuracion.guardar({"fuente": "carpeta", "carpeta_vigilada": str(buzon)})

import detector
import historial
import servidor_web

resultados = [detector.analizar_bytes(p.read_bytes(), p.name) for p in sorted(buzon.glob("*.eml"))]
historial.registrar(resultados, TMP)

servidor_web.PUERTO = 0  # un puerto libre cualquiera
raiz = servidor_web.iniciar_en_hilo().replace("/revision.html", "")


def pedir(ruta, datos=None, token=None):
    req = urllib.request.Request(raiz + ruta, data=None if datos is None else json.dumps(datos).encode(),
                                 headers={"X-Token": token} if token else {})
    return urllib.request.urlopen(req, timeout=5).read().decode()


def accion(c, nombre):
    return json.loads(pedir("/api/accion", {"id": c["id"], "accion": nombre}, servidor_web.TOKEN))


assert not servidor_web.pagina_abierta()
correos = json.loads(pedir("/api/reales"))["correos"]
assert correos and all(c["veredicto"] != "LEGÍTIMO" for c in correos) and servidor_web.pagina_abierta()
assert servidor_web.TOKEN in pedir("/revision.html")
print("✔ lista solo sospechosos y phishing, y detecta que la página está abierta")

try:
    pedir("/api/accion", {"id": correos[0]["id"], "accion": "bloquear"})
    raise SystemExit("se aceptó una acción sin permiso")
except urllib.error.HTTPError as e:
    assert e.code == 403
print("✔ rechaza acciones de páginas ajenas")

c = next(c for c in correos if not c["motivo_no_bloqueo"] and not c["bloqueado"])
assert "texto" in accion(c, "bloquear")
assert detector.dominio_base(c["dominio"]) in detector.DOMINIOS_BLOQUEADOS
assert "texto" in accion(c, "cuarentena")
assert (buzon / "_cuarentena" / c["id"]).is_file() and not (buzon / c["id"]).exists()
assert "error" in accion(c, "cuarentena")
assert "texto" in accion(c, "legitimo")
assert detector.dominio_base(c["dominio"]) not in detector.DOMINIOS_BLOQUEADOS
ahora = next(x for x in json.loads(pedir("/api/reales"))["correos"] if x["id"] == c["id"])
assert ahora["movido"] and ahora["confiable"] and not ahora["bloqueado"]
print("✔ bloquear, cuarentena y «es legítimo» hacen lo que dicen")
pedir("/api/cerrado", {})
assert not servidor_web.pagina_abierta()
print("✔ al cerrar la página, la próxima amenaza vuelve a abrir el panel")
shutil.rmtree(TMP, ignore_errors=True)
print("\nTODO OK")
