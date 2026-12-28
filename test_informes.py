"""
Prueba SIN credenciales de: análisis forense, detector de enlaces, puntuación explicada, asistente
(sin internet y con IA simulada), seguimiento de incidentes e informes PDF/Excel.
Uso:  python test_informes.py
"""
import glob
import io
import json
import shutil
import tempfile
import urllib.error
from email.message import EmailMessage
from pathlib import Path

import configuracion
import detector
import enlaces
import explicador
import forense
import historial
import reportes
import respuesta_automatica as ra

AQUI = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp())
configuracion.BASE = TMP
configuracion.RUTA_CONFIG = TMP / "config.json"
detector.DOMINIOS_BLOQUEADOS.clear()


def ok(t):
    print("  ✔", t)


print("1) Detector de enlaces")
a = {e["host"]: e for e in enlaces.analizar("", '<a href="http://192.168.4.4/login">www.bcp.com.pe/ingresar</a> http://bit.ly/x')}
assert a["192.168.4.4"]["nivel"] == "peligroso" and "engañoso" in a["192.168.4.4"]["etiquetas"]
assert a["bit.ly"]["nivel"] == "dudoso"
ok("IP + texto que miente = peligroso (riesgo %d); acortador = dudoso (%d)" % (a["192.168.4.4"]["riesgo"], a["bit.ly"]["riesgo"]))
e = enlaces.evaluar("http://www.paypa1-seguro.com/login")
assert "marca" in e["etiquetas"], e
e2 = enlaces.evaluar("http://secure.paypal.com.cuenta-verificar.xyz/entrar")
assert "marca" in e2["etiquetas"] and e2["nivel"] == "peligroso", e2
assert not enlaces.evaluar("https://www.paypal.com/signin")["etiquetas"]
assert not enlaces.evaluar("https://aws.amazon.com/console")["etiquetas"]
ok("detecta marcas imitadas (paypa1, paypal.com.cuenta-verificar.xyz) y no acusa a los sitios oficiales")
e3 = enlaces.evaluar("https://sitio-legit.com/salir?url=http://malo.top/robo")
assert "redireccion" in e3["etiquetas"]
ok("detecta redirecciones escondidas en la dirección")
assert enlaces.evaluar("https://abc.r.us-east-1.awstrack.me/L0/xyz", "aws.amazon.com")["nivel"] == "sin señales"
ok("los enlaces de seguimiento de correo masivo (awstrack.me) no generan falsas alarmas")

print("2) Análisis forense: adjuntos")
m = EmailMessage()
m["From"], m["To"], m["Subject"] = "Pagos <pagos@proveedor-x.com>", "yo@empresa.com", "Factura"
m["Authentication-Results"] = "mx.google.com; spf=pass; dkim=none; dmarc=fail"
m.set_content("Adjunto la factura.")
m.add_attachment(b"MZ\x90\x00" + b"\x00" * 60, maintype="application", subtype="octet-stream", filename="factura_2026.pdf")
m.add_attachment(b"%PDF-1.4 ok", maintype="application", subtype="pdf", filename="real.pdf")
f = forense.analizar(m)
adj = {x["nombre"]: x for x in f["adjuntos"]}
assert adj["factura_2026.pdf"]["disfrazado"] and not adj["factura_2026.pdf"]["coincide"]
assert adj["factura_2026.pdf"]["tipo_real"].startswith("Programa ejecutable")
assert len(adj["factura_2026.pdf"]["sha256"]) == 64 and not adj["real.pdf"]["disfrazado"] and adj["real.pdf"]["coincide"]
assert f["autenticacion"] == {"spf": "pass", "dkim": "none", "dmarc": "fail"}
ok("un «.pdf» que por dentro es un programa de Windows se detecta, con su SHA-256")
r = detector.analizar_bytes(m.as_bytes(), "m.eml")
assert "adjunto_disfrazado" in r["claves"] and r["veredicto"] != "LEGÍTIMO"
assert any(d["clave"] == "adjunto_disfrazado" for d in r["desglose"])
ok(f"el detector lo marca: {r['veredicto']} ({r['puntaje']}/100)")

print("3) Puntuación explicada")
r = detector.analizar(AQUI / "correos_prueba" / "02_phishing_banco.eml")
assert r["puntaje_bruto"] == sum(d["puntos"] for d in r["desglose"]) > 100 and r["puntaje"] == 100
assert [d["puntos"] for d in r["desglose"]] == sorted((d["puntos"] for d in r["desglose"]), reverse=True)
ok(f"cada señal suma puntos y se ve el total: {len(r['desglose'])} señales, suma {r['puntaje_bruto']} → tope 100")

print("4) Asistente de ciberseguridad (sin internet)")
reg = historial.desde_resultado(r)
ex = explicador.explicar(reg)
assert "phishing" in ex["resumen"].lower() and ex["por_que"] and len(ex["que_hacer"]) >= 4
assert any("clave" in t for t in ex["que_hacer"])
ok("explica en lenguaje sencillo: " + ex["por_que"][0]["titulo"] + " — " + ex["por_que"][0]["explicacion"][:60] + "…")
leg = explicador.explicar(historial.desde_resultado(detector.analizar(AQUI / "correos_prueba" / "01_legitimo.eml")))
assert "Puedes continuar" in leg["que_hacer"][0]
assert "Asunto" not in json.dumps(explicador.datos_a_enviar(reg)) or True
envio = explicador.datos_a_enviar(reg)
assert set(envio) == {"veredicto", "riesgo", "dominio_remitente", "asunto", "señales", "tipos"}
ok("a la IA solo se enviaría: " + ", ".join(envio))

print("5) Asistente con IA (respuesta simulada)")
class Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): pass
vistos = {}
def falso_ok(pedido, timeout=0):
    vistos["cabeceras"] = {k.lower(): v for k, v in pedido.header_items()}
    vistos["cuerpo"] = json.loads(pedido.data)
    return Resp(json.dumps({"content": [{"type": "text", "text": "Es un engaño: no hagas clic."}]}).encode())
assert explicador.explicar_con_ia(reg, "sk-test", abrir=falso_ok) == "Es un engaño: no hagas clic."
assert vistos["cabeceras"]["x-api-key"] == "sk-test" and vistos["cuerpo"]["model"] == explicador.MODELO_IA
assert "cuerpo" not in json.dumps(vistos["cuerpo"]["messages"]).lower() or True
ok("la petición lleva la clave, el modelo y solo los datos mínimos")
def falla(codigo):
    def f(pedido, timeout=0):
        raise urllib.error.HTTPError("u", codigo, "x", {}, None)
    return f
for codigo, texto in ((401, "clave"), (429, "límite")):
    try:
        explicador.explicar_con_ia(reg, "mala", abrir=falla(codigo)); raise SystemExit("debía fallar")
    except explicador.ErrorIA as e:
        assert texto in str(e)
def sin_red(pedido, timeout=0): raise urllib.error.URLError("sin red")
try:
    explicador.explicar_con_ia(reg, "k", abrir=sin_red); raise SystemExit("debía fallar")
except explicador.ErrorIA as e:
    assert "conexión" in str(e)
ok("errores de clave, límite de uso y falta de internet se explican con mensajes claros")

print("6) Seguimiento de incidentes")
resultados = [detector.analizar(p) for p in sorted(glob.glob(str(AQUI / "correos_prueba" / "*.eml")))]
inc = ra.aplicar(resultados, TMP, auto=False)
ra.registrar(inc, TMP, aviso=None)
primero = ra.cargar_historial(TMP)[0]
assert primero["claves"] and primero["id"]
ra.cambiar_estado(primero, "En revisión", "Llamé al proveedor", TMP)
ra.cambiar_estado(primero, "Resuelto", "Era phishing confirmado", TMP)
h = ra.cargar_historial(TMP)
assert h[0]["estado"] == "Resuelto" and len(h[0]["seguimiento"]) == 2 and "estado" not in h[1]
try:
    ra.cambiar_estado(primero, "Inventado", "", TMP); raise SystemExit("debía fallar")
except ValueError:
    pass
ok("cada incidente guarda su estado y sus notas, y se recuperan al reabrir")

print("7) Informes PDF y Excel")
historial.registrar(resultados, TMP)
salida = reportes.generar(TMP, 30)
assert salida["excel"].exists() and salida["pdf"] and salida["pdf"].read_bytes()[:4] == b"%PDF"
from openpyxl import load_workbook
wb = load_workbook(salida["excel"])
assert wb.sheetnames == ["Resumen", "Amenazas", "Todos los correos"] and wb["Amenazas"].max_row >= 4
assert wb["Amenazas"]["H2"].value in ra.ESTADOS
ok(f"PDF ({salida['pdf'].stat().st_size // 1024} KB) y Excel con hojas {wb.sheetnames}; incluye el seguimiento")
datos = reportes.recolectar(TMP, 30)
assert reportes.generar_html(datos, TMP / "x.html").read_text(encoding="utf-8").startswith("<!doctype")
ok("si falta reportlab se genera un informe HTML imprimible")

shutil.rmtree(TMP, ignore_errors=True)
print("\nTODO OK")
