"""
Prueba SIN internet ni cuenta real del inicio de sesión con Google (OAuth).
Simula Google (token, correo del usuario) y el navegador. Uso:  python test_oauth_simulado.py
"""
import base64, hashlib, imaplib, json, sys, tempfile, threading, types, urllib.parse, urllib.request
from pathlib import Path

SEC = {}
kr = types.ModuleType("keyring")
kr.get_password = lambda s, n: SEC.get(n)
kr.set_password = lambda s, n, v: SEC.__setitem__(n, v)
kr.delete_password = lambda s, n: SEC.pop(n, None)
sys.modules["keyring"] = kr

import configuracion, google_oauth, bot_imap

tmp = Path(tempfile.mkdtemp())
configuracion.BASE = tmp
configuracion.RUTA_CONFIG = tmp / "config.json"
(tmp / "google_client.json").write_text(json.dumps(
    {"installed": {"client_id": "cliente.apps.googleusercontent.com", "client_secret": "GOCSPX-x"}}))

LLAMADAS = []
def post_falso(url, datos):
    LLAMADAS.append((url, dict(datos)))
    if datos.get("grant_type") == "authorization_code":
        return {"access_token": "ACCESO1", "expires_in": 3600, "refresh_token": "REFRESCO1",
                "scope": MODO["scope"]}
    if datos.get("grant_type") == "refresh_token":
        if MODO["vencida"]: raise google_oauth.SesionExpirada("La sesión de Google venció o fue revocada.")
        return {"access_token": "ACCESO2", "expires_in": 3600}
    return {}
google_oauth._post_form = post_falso
google_oauth._get_json = lambda url, token: {"email": "prueba@gmail.com"}
MODO = {"scope": "https://mail.google.com/ openid email", "vencida": False}

def navegador(modo):
    """Simula el navegador: lee la URL de Google y 'redirige' al servidor local."""
    def abrir(url):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        redirect, estado = q["redirect_uri"][0], q["state"][0]
        navegador.url = q
        extra = {"code": "CODIGO", "state": estado}
        if modo == "estado_malo": extra["state"] = "otro"
        if modo == "denegado": extra = {"error": "access_denied"}
        threading.Timer(0.2, lambda: urllib.request.urlopen(redirect + "?" + urllib.parse.urlencode(extra)).read()).start()
        return True
    return abrir

def intentar(modo, esperado_error=None):
    try:
        email = google_oauth.iniciar_sesion(aviso=lambda m: None, abrir=navegador(modo), timeout=10)
        assert esperado_error is None, "debía fallar"
        return email
    except google_oauth.ErrorOAuth as e:
        assert esperado_error and esperado_error in str(e), f"mensaje inesperado: {e}"
        print(f"  ✔ {modo}: {e}")

print("1) Inicio de sesión correcto")
email = intentar("ok")
q = navegador.url
verificador = LLAMADAS[-1][1]["code_verifier"]
desafio = base64.urlsafe_b64encode(hashlib.sha256(verificador.encode()).digest()).rstrip(b"=").decode()
assert email == "prueba@gmail.com" and q["code_challenge"][0] == desafio and q["code_challenge_method"][0] == "S256"
assert "https://mail.google.com/" in q["scope"][0] and q["redirect_uri"][0].startswith("http://127.0.0.1:")
assert SEC["google_refresh:prueba@gmail.com"] == "REFRESCO1"
cfg = configuracion.cargar(); assert cfg["usuario"] == "prueba@gmail.com" and cfg["autenticacion"] == "oauth"
print("  ✔ correo:", email, "| PKCE correcto | sesión guardada en keyring | config.json actualizado")

print("2) Errores")
intentar("estado_malo", "state distinto")
intentar("denegado", "usuario de prueba")
MODO["scope"] = "openid email"; intentar("ok", "No diste permiso"); MODO["scope"] = "https://mail.google.com/ openid email"

print("3) Renovación del token")
google_oauth._CACHE.clear()
assert google_oauth.obtener_access_token("prueba@gmail.com") == "ACCESO2"
n = len(LLAMADAS); assert google_oauth.obtener_access_token("prueba@gmail.com") == "ACCESO2" and len(LLAMADAS) == n
print("  ✔ renueva con la sesión guardada y reutiliza el token mientras sigue vigente")
google_oauth._CACHE.clear(); MODO["vencida"] = True
try: google_oauth.obtener_access_token("prueba@gmail.com"); raise SystemExit("debía fallar")
except google_oauth.SesionExpirada as e: print("  ✔ sesión vencida:", e)
MODO["vencida"] = False

print("4) El bot entra al correo por IMAP con XOAUTH2 (sin contraseña)")
AUTH = []
class IMAPFalso:
    def __init__(self, *a, **k): pass
    def authenticate(self, mec, fn): AUTH.append((mec, fn(b"").decode()))
    def login(self, u, c): raise AssertionError("no debe usar contraseña")
    def select(self, c, readonly=False): return "OK", [b"0"]
    def uid(self, cmd, *a): return "OK", [b""]
    def logout(self): return "BYE", []
imaplib.IMAP4_SSL = IMAPFalso
sys.argv = ["bot_imap.py", "--tarea"]
salida = sys.stdout
try: bot_imap.main()
finally: sys.stdout = salida
mec, cadena = AUTH[0]
assert mec == "XOAUTH2" and cadena == "user=prueba@gmail.com\x01auth=Bearer ACCESO2\x01\x01"
print("  ✔ mecanismo", mec, "con el token de acceso")

print("5) Cerrar sesión")
google_oauth.cerrar_sesion("prueba@gmail.com")
assert "google_refresh:prueba@gmail.com" not in SEC and "usuario" not in configuracion.cargar()
assert any(u == google_oauth.REVOKE_URL for u, _ in LLAMADAS)
print("  ✔ permiso revocado en Google, sesión borrada y config limpia")
print("\nTODO OK")
