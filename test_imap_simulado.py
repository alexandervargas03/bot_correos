"""
Prueba SIN credenciales: simula un servidor IMAP con los correos de correos_prueba/.
Sirve para comprobar que bot_imap.py funciona sin conectarte a tu cuenta real.
Uso:  python test_imap_simulado.py
"""
import sys, imaplib
from pathlib import Path

BASE = Path(__file__).resolve().parent
CORREOS = [p.read_bytes() for p in sorted((BASE / "correos_prueba").glob("*.eml"))]


class IMAPFalso:
    def __init__(self, *a, **k):
        self.buzon = dict(enumerate(CORREOS, start=1))
        self.copiados = []
    def login(self, u, c): return "OK", []
    def select(self, carpeta, readonly=False): return "OK", [b"4"]
    def create(self, n): return "OK", []
    def expunge(self): return "OK", []
    def logout(self): return "BYE", []
    def uid(self, cmd, *args):
        if cmd == "SEARCH":
            return "OK", [b" ".join(str(i).encode() for i in self.buzon)]
        if cmd == "FETCH":
            uid = int(args[0])
            return "OK", [(b"%d (BODY[] {n})" % uid, self.buzon[uid]), b")"]
        if cmd == "COPY":
            self.copiados.append(int(args[0])); return "OK", []
        if cmd == "STORE":
            return "OK", []


imaplib.IMAP4_SSL = IMAPFalso
sys.argv = ["bot_imap.py", "--proveedor", "gmail", "--usuario", "prueba@gmail.com", "--mover"]
import os; os.environ["BOT_CLAVE"] = "clave-falsa"
import bot_imap
bot_imap.main()
