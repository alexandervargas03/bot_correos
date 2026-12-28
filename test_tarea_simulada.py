"""
Prueba SIN credenciales del modo tarea programada (--tarea) con notificaciones a Telegram.
Simula: Gmail (IMAP), el Administrador de credenciales (keyring) y la API de Telegram.
Uso:  python test_tarea_simulada.py
"""
import imaplib, json, sys, types, urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent
BUZON = [p.read_bytes() for p in sorted((BASE / "correos_prueba").glob("*.eml"))]

# --- IMAP falso ---
class IMAPFalso:
    def __init__(self, *a, **k): pass
    def login(self, u, c):
        if c != "clave-guardada": raise imaplib.IMAP4.error("clave incorrecta")
        return "OK", []
    def select(self, carpeta, readonly=False): return "OK", [b"1"]
    def logout(self): return "BYE", []
    def uid(self, cmd, *args):
        if cmd == "SEARCH": return "OK", [b" ".join(str(i).encode() for i in range(1, len(BUZON) + 1))]
        if cmd == "FETCH": return "OK", [(b"x {n}", BUZON[int(args[0]) - 1]), b")"]
        return "OK", []
imaplib.IMAP4_SSL = IMAPFalso

# --- keyring falso (como el Administrador de credenciales) ---
SECRETOS = {"gmail:prueba@gmail.com": "clave-guardada", "telegram_token": "123:TOKEN-FALSO"}
kr = types.ModuleType("keyring")
kr.get_password = lambda servicio, nombre: SECRETOS.get(nombre)
kr.set_password = lambda servicio, nombre, valor: SECRETOS.__setitem__(nombre, valor)
sys.modules["keyring"] = kr

# --- Telegram falso ---
ENVIADOS = []
class RespFalsa:
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def read(self): return b'{"ok": true}'
def urlopen_falso(req, timeout=0):
    ENVIADOS.append((req.full_url, json.loads(req.data.decode())))
    return RespFalsa()
urllib.request.urlopen = urlopen_falso

import configuracion, bot_imap
configuracion.guardar({"usuario": "prueba@gmail.com", "proveedor": "gmail", "telegram_chat_id": "999"})
salida_original = sys.stdout
try:
    sys.argv = ["bot_imap.py", "--tarea"]
    bot_imap.main()                                   # 1.ª vez: historial, sin avisos
    BUZON.append((BASE / "correos_prueba" / "02_phishing_banco.eml").read_bytes())  # llega un phishing
    bot_imap.main()                                   # 2.ª vez: solo el nuevo, con aviso
    bot_imap.main()                                   # 3.ª vez: nada nuevo
finally:
    sys.stdout = salida_original
    (BASE / "config.json").unlink(missing_ok=True)

print("Avisos enviados a Telegram:", len(ENVIADOS))
for url, cuerpo in ENVIADOS:
    print("URL termina en:", url.split("/")[-1], "| chat_id:", cuerpo["chat_id"])
    print(cuerpo["text"])
print("\n--- reportes/bot.log (resumen) ---")
for l in (BASE / "reportes" / "bot.log").read_text(encoding="utf-8").splitlines():
    if l.startswith(("=====", "Revisando", "Excel", "📨", "[", "(Primera", "🚨")): print(l)
