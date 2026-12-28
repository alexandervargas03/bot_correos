"""
Prueba SIN credenciales de las funciones nuevas: fraude de pago (BEC), suplantación de dominios de confianza
y perfil del remitente.   Uso:  python test_innovacion.py
"""
import json
import tempfile
from pathlib import Path

import detector
import fraude_pago
import perfil_remitente
import suplantacion

AQUI = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp())
(TMP / "reportes").mkdir()
perfil_remitente.BASE = TMP  # historial de prueba, no el real
detector.DOMINIOS_BLOQUEADOS.clear()
detector.DOMINIOS_CONFIABLES.clear()
detector.DOMINIOS_CONFIABLES.update({"proveedor.com", "autonoma.edu.pe"})


def ok(t):
    print("  ✔", t)


def correo(de, asunto, cuerpo, extra=""):
    return (f"From: {de}\nTo: yo@example.com\nSubject: {asunto}\n{extra}"
            f"Content-Type: text/plain; charset=utf-8\n\n{cuerpo}\n").encode("utf-8")


print("1) Fraude de pago (BEC)")
assert fraude_pago.analizar("Actualizamos nuestro número de cuenta bancaria, deposite en la nueva")
assert fraude_pago.analizar("We have a new bank account, please update your payment details")
assert fraude_pago.analizar("Haz una transferencia hoy mismo. Es confidencial, no lo comentes con nadie")
assert fraude_pago.analizar("Necesito que compres tarjetas de regalo hoy mismo")
assert not fraude_pago.analizar("Adjuntamos su factura. El pago se realiza a la cuenta registrada en su ficha.")
assert not fraude_pago.analizar("Recordatorio: su pago vence el 15. Gracias por su compra.")
ok("detecta cambio de cuenta, pago urgente y secreto, y tarjetas de regalo; no marca una factura normal")
r = detector.analizar_bytes(correo("Pagos <pagos@x-prov.com>", "Cambio de cuenta",
                                   "Actualizamos nuestro número de cuenta. Pague hoy a la nueva cuenta."), "a.eml")
assert "fraude_pago" in r["claves"] and r["veredicto"] == "SOSPECHOSO", r
assert r["playbook"][0].startswith("FINANZAS") and any(t["mitre"] == "T1657" for t in __import__("clasificacion").clasificar(r["claves"]))
ok(f"sin otras señales es SOSPECHOSO ({r['puntaje']}/100) y el playbook exige verificar por teléfono antes de pagar")
auth = "Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass\n"
r = detector.analizar_bytes(correo("Proveedor <ventas@proveedor.com>", "Cambio de cuenta",
                                   "Actualizamos nuestro número de cuenta bancaria.", auth), "b.eml")
assert "fraude_pago" in r["claves"] and r["veredicto"] == "SOSPECHOSO", r
ok("aun un proveedor de confianza que pide cambiar su cuenta queda SOSPECHOSO (cuenta posiblemente hackeada)")

print("2) Suplantación de tus dominios de confianza")
conf = detector.DOMINIOS_CONFIABLES
p = lambda d: suplantacion.parecidos(d, conf, detector.dominio_base, detector.etiqueta_principal)
assert p("proveed0r.com") == ["proveedor.com"] and p("rnicrosoft.com") == []
assert p("autonorna.edu.pe") == ["autonoma.edu.pe"] and p("proveedor.xyz") == ["proveedor.com"]
assert p("proveedor.com") == [] and p("mail.proveedor.com") == [] and p("otraempresa.com") == []
ok("detecta 0↔o, rn↔m y la misma marca con terminación de riesgo; no marca el dominio real ni sus subdominios")
r = detector.analizar_bytes(correo("Soporte <a@autonorna.edu.pe>", "Hola", "Buen día"), "c.eml")
assert "imita_confiable" in r["claves"] and r["veredicto"] == "SOSPECHOSO", r
ok(f"un correo de autonorna.edu.pe queda SOSPECHOSO ({r['puntaje']}/100)")

print("3) Perfil del remitente")
hist = [{"veredicto": "LEGÍTIMO", "remitente": "carlos@proveedor.com", "nombre": "Carlos Ruiz"},
        {"veredicto": "PHISHING", "remitente": "malo@x.com", "nombre": "Pedro Malo"}]
(TMP / "reportes" / "historial.jsonl").write_text("\n".join(json.dumps(h) for h in hist), encoding="utf-8")
assert perfil_remitente.evaluar("Carlos Ruiz", "carlos@proveedor.com")["previos"] == 1
assert perfil_remitente.evaluar("Pedro Malo", "malo@x.com")["primer_contacto"]  # lo malo no genera confianza
ok("solo los correos legítimos del historial construyen confianza")
r = detector.analizar_bytes(correo("Carlos Ruiz <carlos@pagos-nuevo.net>", "Hola", "Saludos"), "d.eml")
assert "contacto_suplantado" in r["claves"] and r["veredicto"] == "LEGÍTIMO", r  # 25 pts: solo avisa
r = detector.analizar_bytes(correo("Carlos Ruiz <carlos@pagos-nuevo.net>", "Cambio de cuenta",
                                   "Actualizamos nuestro número de cuenta bancaria, pague hoy."), "e.eml")
assert {"contacto_suplantado", "fraude_pago"} <= set(r["claves"]) and r["veredicto"] == "PHISHING", r
ok(f"«Carlos Ruiz» escribiendo desde otro dominio y pidiendo cambiar la cuenta → PHISHING ({r['puntaje']}/100)")
r = detector.analizar_bytes(correo("Carlos Ruiz <carlos@proveedor.com>", "Cambio de cuenta",
                                   "Actualizamos nuestro número de cuenta bancaria."), "f.eml")
assert "contacto_suplantado" not in r["claves"] and "contacto_nuevo" not in r["claves"]
ok("el mismo contacto desde su dirección habitual no activa señales de perfil")
r = detector.analizar_bytes(correo("Nadie <z@raro.com>", "Hola", "Compra tarjetas de regalo hoy mismo"), "g.eml")
assert "contacto_nuevo" in r["claves"]
r = detector.analizar_bytes(correo("Nadie <z@raro.com>", "Hola", "Buen día, nos vemos mañana"), "h.eml")
assert "contacto_nuevo" not in r["claves"] and r["veredicto"] == "LEGÍTIMO"
ok("un primer contacto solo suma si además pide un pago; un correo normal de alguien nuevo no genera ruido")

print("4) Los correos de ejemplo no cambian")
esperado = {"01_legitimo": "LEGÍTIMO", "02_phishing_banco": "PHISHING", "03_factura_adjunto": "PHISHING",
            "04_sospechoso_leve": "SOSPECHOSO", "05_legitimo_estilo_aws": "LEGÍTIMO", "06_suplanta_dominio_confiable": "PHISHING"}
detector.DOMINIOS_CONFIABLES.update(detector._cargar_lista("dominios_confiables.txt"))
for n, v in esperado.items():
    assert detector.analizar(AQUI / "correos_prueba" / f"{n}.eml")["veredicto"] == v, n
for n, v in {"07_fraude_cambio_cuenta": "PHISHING", "08_dominio_casi_igual": "PHISHING", "09_factura_normal": "LEGÍTIMO"}.items():
    assert detector.analizar(AQUI / "correos_prueba" / "avanzados" / f"{n}.eml")["veredicto"] == v, n
ok("6 correos originales sin cambios y 3 nuevos (fraude de pago, dominio casi igual, factura normal) correctos")
print("5) Panel web AEGIS")
import servidor_web
r = detector.analizar(AQUI / "correos_prueba" / "avanzados" / "07_fraude_cambio_cuenta.eml")
pub = servidor_web._publico(r, 1.0)
assert any("T1657" in x for x in pub["tipos"]) and pub["que_hacer"][0].startswith("No pagues")
assert pub["desglose"][0]["puntos"] == 35 and "fraude_pago" in pub["claves"]
servidor_web.cargar_ejemplos()
assert len(servidor_web._casos) == 9
ok("el panel recibe tipos MITRE, desglose del puntaje y «qué hacer» (primero: no pagar sin llamar); la simulación incluye los 9 correos")
print("\nTODO OK")
