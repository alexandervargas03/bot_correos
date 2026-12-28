"""
Prueba con Telegram simulado (sin red) de los botones de acción.
Ejecuta:  python test_respuesta_simulado.py
Comprueba: alerta con botones, bloquear dominio (y que el detector lo use), es legítimo (aprende),
cuarentena en modo carpeta, doble toque, usuario no autorizado y acciones simuladas en la demo.
"""
import shutil
import tempfile
from pathlib import Path

import configuracion
import detector
import notificador
import respuesta_telegram as rt

tmp = Path(tempfile.mkdtemp())
carpeta = tmp / "bandeja"
carpeta.mkdir()
shutil.copy(Path(__file__).parent / "correos_prueba" / "02_phishing_banco.eml", carpeta / "02.eml")
configuracion.BASE = tmp
configuracion.cargar = lambda: {"fuente": "carpeta", "carpeta_vigilada": str(carpeta)}
notificador.credenciales_telegram = lambda: ("123456:TOKEN_FALSO", "777")

enviados, respuestas = [], []


def api_falsa(token, metodo, datos, timeout=15):
    (enviados if metodo == "sendMessage" else respuestas).append((metodo, datos))
    return {"ok": True, "result": []}


rt._api = api_falsa
avisos = []
rt.suscribir(avisos.append)


def pulsar(boton, usuario="777", chat="777"):
    cb = {"id": "x", "from": {"id": int(usuario)}, "data": boton,
          "message": {"message_id": 5, "chat": {"id": int(chat)}, "text": "alerta"}}
    rt._manejar(cb, "t", "777")


def alerta(demo=False):
    r = detector.analizar(carpeta / "02.eml" if not demo else Path(__file__).parent / "correos_prueba" / "02_phishing_banco.eml")
    r["id"] = "02.eml|1|1"
    assert rt.enviar_alerta(r, demo=demo)
    return r, enviados[-1][1], list(rt._leer())[-1]


# 1) alerta con botones
r, msg, aid = alerta()
botones = [b["callback_data"] for fila in msg["reply_markup"]["inline_keyboard"] for b in fila]
assert botones == [f"b:{aid}", f"q:{aid}", f"l:{aid}"], botones
assert "PHISHING" in msg["text"] and "bcp-seguridad-peru.xyz" in msg["text"]

# 2) usuario no autorizado: no pasa nada
pulsar(f"b:{aid}", usuario="999", chat="999")
assert not (tmp / "dominios_bloqueados.txt").exists() and "no autorizado" in avisos[-1].lower()

# 3) bloquear dominio -> archivo + el detector lo marca aunque no tenga otras señales
pulsar(f"b:{aid}")
assert "bcp-seguridad-peru.xyz" in (tmp / "dominios_bloqueados.txt").read_text()
sin_senales = b"From: Algo <a@bcp-seguridad-peru.xyz>\nSubject: hola\nContent-Type: text/plain\n\nhola"
v = detector.analizar_bytes(sin_senales, "x.eml")
assert v["veredicto"] == "PHISHING" and any("bloqueo" in h for h in v["hallazgos"]), v

# 4) doble toque: se avisa que ya estaba resuelto, sin repetir
n = len((tmp / "dominios_bloqueados.txt").read_text().splitlines())
pulsar(f"q:{aid}")
assert "Ya resolviste" in respuestas[-1][1]["text"]
assert len((tmp / "dominios_bloqueados.txt").read_text().splitlines()) == n

# 5) es legítimo -> aprende: sale de bloqueados y entra a confiables
r, msg, aid2 = alerta()
pulsar(f"l:{aid2}")
assert "bcp-seguridad-peru.xyz" in (tmp / "dominios_confiables.txt").read_text()
assert "bcp-seguridad-peru.xyz" not in (tmp / "dominios_bloqueados.txt").read_text()

# 6) cuarentena en modo carpeta
r, msg, aid3 = alerta()
pulsar(f"q:{aid3}")
assert not (carpeta / "02.eml").exists() and (carpeta / "_cuarentena" / "02.eml").exists()

# 7) demo: respuesta simulada, no escribe nada
r, msg, aid4 = alerta(demo=True)
assert msg["text"].startswith("🎬 DEMO")
pulsar(f"b:{aid4}")
assert "(demo)" in avisos[-1]
assert "bcp-seguridad-peru.xyz" not in (tmp / "dominios_bloqueados.txt").read_text()

# 8) alerta inexistente
pulsar("b:noexiste")
assert "ya no está disponible" in respuestas[-1][1]["text"]

shutil.rmtree(tmp)
print("✔ Todas las pruebas de botones de Telegram pasaron.")
