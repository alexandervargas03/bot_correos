"""
Prueba SIN internet del envío del correo de prueba. El servidor SMTP simulado imita a Gmail:
exige EHLO antes de AUTH y rechaza MAIL FROM si no hubo autenticación (530).
Uso:  python test_envio_simulado.py
"""
import base64, imaplib, smtplib, sys, tempfile, types
from pathlib import Path

SEC = {}
kr = types.ModuleType("keyring"); kr.get_password = lambda s, n: SEC.get(n); kr.set_password = lambda s, n, v: SEC.__setitem__(n, v)
sys.modules["keyring"] = kr
import configuracion, google_oauth, enviar_prueba

tmp = Path(tempfile.mkdtemp()); configuracion.BASE = tmp; configuracion.RUTA_CONFIG = tmp / "config.json"
configuracion.guardar({"usuario": "yo@gmail.com", "autenticacion": "oauth"})
google_oauth.obtener_access_token = lambda email: "GOOD"

SERVIDOR = {"entregados": [], "smtp_caido": False}

class SMTPGmailFalso(smtplib.SMTP):
    def __init__(self, *a, **k):
        if SERVIDOR["smtp_caido"]: raise OSError("[WinError 10060] se agotó el tiempo de espera")
        smtplib.SMTP.__init__(self); self.est = {"ehlo": False, "auth": False}; self._ult = None
    def putcmd(self, cmd, args=""): self._ult = (cmd.lower(), args)
    def send(self, s): self._ult = ("cuerpo", s)
    def close(self): pass
    def getreply(self):
        c, a = self._ult
        if c in ("ehlo", "helo"): self.est["ehlo"] = True; return 250, b"smtp.gmail.com\nAUTH LOGIN XOAUTH2 PLAIN\nSIZE 35882577"
        if c == "auth":
            if not self.est["ehlo"]: return 503, b"5.5.1 Error: send HELO/EHLO first"   # smtplib lo toma como "ya autenticado"
            ok = base64.b64decode(a.split()[1]).decode().endswith("Bearer GOOD\x01\x01")
            self.est["auth"] = ok; return (235, b"2.7.0 Accepted") if ok else (535, b"5.7.8 rechazado")
        if c == "mail": return (250, b"OK") if self.est["auth"] else (530, b"5.7.0 Authentication Required")
        if c == "rcpt": return 250, b"OK"
        if c == "data": return 354, b"go ahead"
        if c == "cuerpo": SERVIDOR["entregados"].append(a); return 250, b"queued"
        return 221, b"bye"
smtplib.SMTP_SSL = SMTPGmailFalso

class IMAPFalso:
    def __init__(self, *a, **k): self.ok = False
    def authenticate(self, mec, fn): self.ok = fn(b"").endswith(b"Bearer GOOD\x01\x01")
    def append(self, carpeta, flags, fecha, datos):
        if not self.ok: return "NO", [b"no auth"]
        SERVIDOR["entregados"].append(("IMAP", carpeta, datos)); return "OK", [b"appended"]
    def logout(self): return "BYE", []
imaplib.IMAP4_SSL = IMAPFalso

def comprobar(c, msg):
    print(("  ✔ " if c else "  ✘ FALLA: ") + msg); assert c, msg

print("1) Gmail SMTP responde normal")
usuario, metodo = enviar_prueba.enviar("phishing")
comprobar(usuario == "yo@gmail.com" and metodo == "smtp" and len(SERVIDOR["entregados"]) == 1, f"enviado por SMTP, autenticado antes de enviar (método: {metodo})")

print("2) La red bloquea SMTP (pasa en redes de universidades): se entrega por IMAP")
SERVIDOR["smtp_caido"] = True; SERVIDOR["entregados"].clear()
usuario, metodo = enviar_prueba.enviar("sospechoso")
e = SERVIDOR["entregados"][0]
comprobar(metodo == "imap" and e[0] == "IMAP" and e[1] == "INBOX" and b"Verifica tu cuenta" in e[2], "se dejó directamente en la Bandeja de entrada por IMAP")
comprobar(b"Date:" in e[2] and b"Message-ID:" in e[2], "el mensaje lleva Date y Message-ID")

print("3) Ambos caminos fallan: mensaje claro")
google_oauth.obtener_access_token = lambda email: "MALO"
try: enviar_prueba.enviar("adjunto"); comprobar(False, "debía fallar")
except enviar_prueba.ErrorEnvio as err: comprobar("SMTP" in str(err) and "IMAP" in str(err), "error: " + str(err))
print("\nTODO OK")
