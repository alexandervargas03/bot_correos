"""
Prueba SIN credenciales del modo automático (--vigilar) con un servidor IMAP simulado.
Ciclo 1: revisa los correos que ya hay. Durante la espera "llega" un phishing nuevo.
Ciclo 2: debe revisar SOLO el correo nuevo. Luego se detiene.
Uso:  python test_vigilar_simulado.py
"""
import imaplib, os, sys, tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
BUZON = [p.read_bytes() for p in sorted((BASE / "correos_prueba").glob("*.eml"))]


class IMAPFalso:
    def __init__(self, *a, **k): pass
    def login(self, u, c): return "OK", []
    def select(self, carpeta, readonly=False): return "OK", [b"1"]
    def create(self, n): return "OK", []
    def expunge(self): return "OK", []
    def logout(self): return "BYE", []
    def uid(self, cmd, *args):
        if cmd == "SEARCH":
            return "OK", [b" ".join(str(i).encode() for i in range(1, len(BUZON) + 1))]
        if cmd == "FETCH":
            return "OK", [(b"x {n}", BUZON[int(args[0]) - 1]), b")"]
        return "OK", []


imaplib.IMAP4_SSL = IMAPFalso
import bot_imap

esperas = []
def sleep_falso(segundos):
    esperas.append(segundos)
    if len(esperas) == 1:
        BUZON.append((BASE / "correos_prueba" / "02_phishing_banco.eml").read_bytes())  # llega correo nuevo
    else:
        raise KeyboardInterrupt

bot_imap.time.sleep = sleep_falso
os.environ["BOT_CLAVE"] = "clave-falsa"
with tempfile.TemporaryDirectory() as tmp:
    sys.argv = ["bot_imap.py", "--proveedor", "gmail", "--usuario", "prueba@gmail.com",
                "--vigilar", "5", "--estado", str(Path(tmp) / "estado.json")]
    bot_imap.main()
print("\nEsperas simuladas (segundos):", esperas)
