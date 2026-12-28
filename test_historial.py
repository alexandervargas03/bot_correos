"""
Prueba SIN credenciales del historial, la clasificación de amenazas (MITRE ATT&CK) y la detección de
cuentas de confianza comprometidas.   Uso:  python test_historial.py
"""
import shutil
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import clasificacion
import detector
import enviar_prueba
import historial

AQUI = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp())


def ok(t):
    print("  ✔", t)


print("1) Clasificación de amenazas")
t = clasificacion.clasificar(["url_ip", "credenciales", "suplantacion_nombre", "xyz"])
assert [x["nombre"] for x in t] == ["Suplantación de identidad", "Enlace malicioso", "Robo de credenciales"]
assert [x["mitre"] for x in t] == ["T1656", "T1566.002", "T1598"]
assert clasificacion.clasificar([]) == []
ok("señales → tipos de ataque con su técnica MITRE ATT&CK: " + " | ".join(clasificacion.etiqueta(x) for x in t))

print("2) Cuenta de confianza comprometida")
detector.DOMINIOS_BLOQUEADOS.clear()
detector.DOMINIOS_CONFIABLES.add("autonoma.edu.pe")
auth = "mx.google.com; dkim=pass; spf=pass; dmarc=pass"
m = enviar_prueba.construir_mensaje("phishing", "alguien@autonoma.edu.pe")
m["Authentication-Results"] = auth
r = detector.analizar_bytes(m.as_bytes(), "p.eml")
assert r["veredicto"] == "PHISHING" and "comprometida" in r["nota"], r
ok(f"un correo de phishing desde un dominio confiable con autenticación válida ahora es {r['veredicto']} ({r['puntaje']}/100)")
m = enviar_prueba.construir_mensaje("sospechoso", "alguien@autonoma.edu.pe")
m["Authentication-Results"] = auth
assert detector.analizar_bytes(m.as_bytes(), "s.eml")["veredicto"] != "PHISHING"
ok("un aviso dudoso desde ese mismo dominio sigue sin ser phishing (no hay falsos positivos de más)")
for n, esperado in (("01_legitimo", "LEGÍTIMO"), ("02_phishing_banco", "PHISHING"), ("03_factura_adjunto", "PHISHING"),
                    ("04_sospechoso_leve", "SOSPECHOSO"), ("05_legitimo_estilo_aws", "LEGÍTIMO"),
                    ("06_suplanta_dominio_confiable", "PHISHING")):
    assert detector.analizar(AQUI / "correos_prueba" / f"{n}.eml")["veredicto"] == esperado, n
ok("los 6 correos de ejemplo conservan su veredicto")

print("3) Historial y estadísticas")
resultados = [detector.analizar(p) for p in sorted((AQUI / "correos_prueba").glob("*.eml"))]
resultados[1]["acciones"] = ["Movido a la carpeta Cuarentena_Bot del buzón."]
resultados[1]["dominio_bloqueado_auto"] = True
regs = historial.registrar(resultados, TMP)
assert len(regs) == 6 and len(historial.cargar(TMP)) == 6
assert regs[1]["contenido"] and regs[1]["bloqueado"] and regs[1]["tipos"]
ok("los 6 correos quedan guardados con riesgo, tipos, señales y acciones")
res = historial.resumen(regs)
assert (res["total"], res["phishing"], res["sospechoso"], res["legitimo"], res["contenidos"], res["bloqueados"]) == (6, 3, 1, 2, 1, 1), res
ok(f"resumen: {res}")
dias = historial.por_dia(regs, 7)
assert len(dias) == 7 and dias[-1]["phishing"] == 3 and dias[-1]["legitimo"] == 2
ok("actividad por día: hoy = " + str({k: dias[-1][k] for k in ("legitimo", "sospechoso", "phishing")}))
antiguo = dict(regs[0], fecha=f"{datetime.now() - timedelta(days=3):%Y-%m-%d %H:%M:%S}", veredicto="PHISHING")
assert sum(d["phishing"] for d in historial.por_dia(regs + [antiguo], 7)) == 4
assert historial.por_dia([dict(regs[0], fecha="2020-01-01 00:00:00")], 7)[-1]["legitimo"] == 0
ok("los correos se reparten por su fecha y los muy antiguos no cuentan")
top = historial.top_dominios(regs, 3)
assert top and top[0][1] >= 1 and all(d for d, _, _ in top)
ok("dominios más peligrosos: " + ", ".join(f"{d} ({c})" for d, c, _ in top))
tipos = historial.por_tipo(regs)
assert tipos and tipos[0][3] >= 1
ok("tipos de amenaza más frecuentes: " + ", ".join(f"{n} ({c})" for n, _, _, c in tipos[:3]))

print("4) Limpiar archiva también el historial")
import limpieza
(TMP / "cuarentena").mkdir()
destino = limpieza.archivar_y_limpiar(TMP)
assert not historial.ruta(TMP).exists() and (destino / "historial.jsonl").exists()
ok("historial.jsonl se mueve a reportes/archivo/ como el resto de los reportes")

shutil.rmtree(TMP, ignore_errors=True)
print("\nTODO OK")
