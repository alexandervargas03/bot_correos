"""
Prueba SIN credenciales del Centro de respuesta automática (usa una carpeta temporal).
Uso:  python test_respuesta_automatica.py
"""
import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

import configuracion

AQUI = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp())
configuracion.BASE = TMP
configuracion.RUTA_CONFIG = TMP / "config.json"
(TMP / "dominios_confiables.txt").write_text("proveedor-confiable.com\nsignin.aws\nsignup.aws\n", encoding="utf-8")
(TMP / "dominios_bloqueados.txt").write_text("# vacio\n", encoding="utf-8")

import bot_imap
import detector
import respuesta_automatica as ra
import respuesta_telegram

detector.DOMINIOS_CONFIABLES.clear(); detector.DOMINIOS_CONFIABLES.update({"proveedor-confiable.com", "signin.aws", "signup.aws"})
detector.DOMINIOS_BLOQUEADOS.clear()


def ok(texto):
    print("  ✔", texto)


def caso(nombre):
    d = TMP / nombre
    d.mkdir()
    for p in (AQUI / "correos_prueba").glob("*.eml"):
        shutil.copy2(p, d / p.name)
    return d


vistos = []
ra.suscribir(vistos.append)

print("1) Modo carpeta con respuesta automática ENCENDIDA")
carpeta = caso("entrada")
estado = {}
import time; time.sleep(0)
resultados, inicial = __import__("carpeta_vigilada").revisar(carpeta, estado, TMP, cantidad=50, espera=0)
args = argparse.Namespace(notificar=False, respuesta_auto=True, fuente="carpeta", carpeta_eml=str(carpeta), usuario="")
bot_imap.procesar_resultados(resultados, inicial, args, TMP)
por_nombre = {r["archivo"]: r for r in resultados}
frases = (TMP / "dominios_bloqueados.txt").read_text(encoding="utf-8")
assert "bcp-seguridad-peru.xyz" in frases, frases
ok("el dominio del phishing bancario (riesgo 100) quedó bloqueado")
assert "signin.aws" not in frases and "signup.aws" not in frases
ok("un phishing que suplanta a un dominio confiable (signin.aws) se contiene, pero ese dominio NO se bloquea")
assert "proveedor-servicios.com" not in frases
ok("el phishing con riesgo 75 (< 80) se contiene, pero su dominio espera tu decisión")
assert not (carpeta / "02_phishing_banco.eml").exists() and (carpeta / "_cuarentena" / "02_phishing_banco.eml").exists()
ok("el phishing salió de la carpeta vigilada hacia _cuarentena")
assert (carpeta / "04_sospechoso_leve.eml").exists()
ok("el correo sospechoso NO se movió: lo decide una persona")
assert (carpeta / "01_legitimo.eml").exists() and (carpeta / "05_legitimo_estilo_aws.eml").exists()
ok("los legítimos quedaron intactos")
assert "bloqueado" in por_nombre["02_phishing_banco.eml"]["accion_automatica"]
ok("la acción automática queda escrita en el resultado: " + por_nombre["02_phishing_banco.eml"]["accion_automatica"][:70] + "…")

print("2) Registro de incidentes")
lineas = [json.loads(l) for l in ra.ruta_registro(TMP).read_text(encoding="utf-8").splitlines()]
assert len(lineas) == 4 and len(vistos) == 4, (len(lineas), len(vistos))  # 3 phishing + 1 sospechoso
ok("4 incidentes guardados y avisados a la ventana (3 phishing + 1 sospechoso)")
inc = next(i for i in lineas if "BCP" in i["asunto"] or "cuenta será bloqueada" in i["asunto"])
assert inc["bloqueado"] == "bcp-seguridad-peru.xyz" and inc["contenido"] is True
assert all(inc["fases"][str(n)] for n in range(5))
ok("el incidente tiene las 5 fases con acciones reales: " + " | ".join(inc["fases"]["2"]))
assert "playbook" not in inc
assert len(ra.cargar_historial(TMP)) == 4
ok("el historial se puede volver a cargar")

print("3) Segunda pasada: el dominio aprendido bloquea solo")
(carpeta / "nuevo.eml").write_bytes((AQUI / "correos_prueba" / "02_phishing_banco.eml").read_bytes().replace(
    b"Subject:", b"Subject: [otro] "))
res2, ini2 = __import__("carpeta_vigilada").revisar(carpeta, estado, TMP, cantidad=50, espera=0)
assert len(res2) == 1 and res2[0]["veredicto"] == "PHISHING"
bot_imap.procesar_resultados(res2, ini2, args, TMP)
assert not (carpeta / "nuevo.eml").exists()
ok("un correo nuevo del mismo dominio se detecta y se contiene sin intervención")

print("4) Deshacer un bloqueo")
ra.deshacer_bloqueo("bcp-seguridad-peru.xyz", TMP)
assert "bcp-seguridad-peru.xyz" not in (TMP / "dominios_bloqueados.txt").read_text(encoding="utf-8")
assert "bcp-seguridad-peru.xyz" not in detector.DOMINIOS_BLOQUEADOS
hist = ra.cargar_historial(TMP)
assert all(i.get("deshecho") for i in hist if i.get("bloqueado") == "bcp-seguridad-peru.xyz")
ok("el dominio se desbloquea y el historial lo recuerda")

print("5) Protecciones: nunca se bloquea lo que no se debe")
assert ra.motivo_no_bloqueo("gmail.com")
assert ra.motivo_no_bloqueo("autonoma.edu.pe", usuario="alguien@autonoma.edu.pe") == "es tu propio dominio"
assert ra.motivo_no_bloqueo("proveedor-confiable.com")
assert ra.motivo_no_bloqueo("estafa-total.xyz") == ""
assert ra.motivo_no_bloqueo("") != ""
ok("proveedor público, dominio propio, dominio confiable y dominio vacío: protegidos")

print("6) Respuesta automática APAGADA: solo analiza y avisa")
carpeta2 = caso("apagada")
est2 = {}
res3, ini3 = __import__("carpeta_vigilada").revisar(carpeta2, est2, TMP, cantidad=50, espera=0)
args_off = argparse.Namespace(notificar=False, respuesta_auto=False, fuente="carpeta", carpeta_eml=str(carpeta2), usuario="")
antes = (TMP / "dominios_bloqueados.txt").read_text(encoding="utf-8")
bot_imap.procesar_resultados(res3, ini3, args_off, TMP)
assert (carpeta2 / "02_phishing_banco.eml").exists()
assert (TMP / "dominios_bloqueados.txt").read_text(encoding="utf-8") == antes
ok("nada se movió ni se bloqueó")

print("7) Alertas de Telegram: no ofrecen lo que el bot ya hizo")
enviados = []
respuesta_telegram._api = lambda token, metodo, datos, timeout=15: (enviados.append(datos) or {"ok": True})
import notificador
notificador.credenciales_telegram = lambda: ("123:ABC", "1")
r = por_nombre["02_phishing_banco.eml"]
r["movido_auto"] = True
assert respuesta_telegram.enviar_alerta(r)
teclado = enviados[-1]["reply_markup"]["inline_keyboard"]
textos = [b["text"] for fila in teclado for b in fila]
assert textos == ["✅ Es legítimo"], textos
assert "Acción automática" in enviados[-1]["text"] and "¿Fue un error?" in enviados[-1]["text"]
ok("solo queda el botón «Es legítimo» (deshacer) y el mensaje cuenta lo que se hizo")


print("8) Gmail (IMAP simulado): el phishing sale de la bandeja y se bloquea el dominio")
import imaplib
CORREOS = {i: q.read_bytes() for i, q in enumerate(sorted((AQUI / "correos_prueba").glob("*.eml")), 1)}


class IMAPFalso:
    ultimo = None
    def __init__(self, *a, **k):
        self.copiados, self.solo_lectura = [], None
        IMAPFalso.ultimo = self
    def login(self, u, c): return "OK", []
    def select(self, carpeta, readonly=False):
        self.solo_lectura = readonly
        return "OK", [b"6"]
    def create(self, n): return "OK", []
    def expunge(self): return "OK", []
    def logout(self): return "BYE", []
    def uid(self, cmd, *a):
        if cmd == "SEARCH": return "OK", [b" ".join(str(i).encode() for i in CORREOS)]
        if cmd == "FETCH": return "OK", [(b"%d (BODY[] {n})" % int(a[0]), CORREOS[int(a[0])]), b")"]
        if cmd == "COPY": self.copiados.append(int(a[0])); return "OK", []
        return "OK", []


imaplib.IMAP4_SSL = IMAPFalso
detector.DOMINIOS_BLOQUEADOS.clear()
(TMP / "dominios_bloqueados.txt").write_text("", encoding="utf-8")
args_imap = argparse.Namespace(proveedor="gmail", servidor=None, usuario="yo@gmail.com", carpeta="INBOX", cantidad=20,
                               solo_no_leidos=False, mover=True, respuesta_auto=True, fuente="imap", carpeta_eml=None,
                               oauth=False, client_id=None, notificar=False)
res, ini = bot_imap.una_pasada(args_imap, "x", TMP, {}, usar_estado=False)
assert IMAPFalso.ultimo.solo_lectura is False
assert sorted(IMAPFalso.ultimo.copiados) == [2, 3, 6], IMAPFalso.ultimo.copiados  # los 3 PHISHING
ok("los 3 phishing se movieron a Cuarentena_Bot; el sospechoso y los legítimos siguen en la bandeja")
bot_imap.procesar_resultados(res, ini, args_imap, TMP)
assert "bcp-seguridad-peru.xyz" in (TMP / "dominios_bloqueados.txt").read_text(encoding="utf-8")
ok("y el dominio del phishing bancario quedó bloqueado")

print("9) Con la respuesta automática apagada, Gmail se abre en modo solo lectura")
args_imap.mover = False; args_imap.respuesta_auto = False
res, ini = bot_imap.una_pasada(args_imap, "x", TMP, {}, usar_estado=False)
assert IMAPFalso.ultimo.solo_lectura is True and IMAPFalso.ultimo.copiados == []
ok("no se toca ningún correo del buzón")

shutil.rmtree(TMP, ignore_errors=True)
print("\nTODO OK")
