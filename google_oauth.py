"""
Inicio de sesión con Google (OAuth 2.0 para aplicaciones de escritorio), usando solo la biblioteca estándar.
Reemplaza la "contraseña de aplicación": la persona inicia sesión en su navegador y da permiso al bot.

Requisitos (se hacen una sola vez, ver GUIA_APP.md):
  - Un cliente OAuth de tipo "Aplicación de escritorio" creado en Google Cloud, guardado como google_client.json.
  - Mientras la app de Google esté en modo "Prueba", solo pueden entrar los correos agregados como
    usuarios de prueba, y Google pide volver a iniciar sesión cada 7 días.
El permiso que se pide es https://mail.google.com/ (necesario para leer el correo por IMAP).
"""
import base64
import hashlib
import http.server
import json
import secrets
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

import configuracion

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
REVOKE_URL = "https://oauth2.googleapis.com/revoke"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
SCOPE_CORREO = "https://mail.google.com/"
SCOPES = f"{SCOPE_CORREO} openid email"

_CACHE = {}  # email -> (access_token, momento de vencimiento)


class ErrorOAuth(Exception):
    """Error con un mensaje en español listo para mostrar a la persona."""


class SesionExpirada(ErrorOAuth):
    pass


PAGINA_OK = ("<html><meta charset='utf-8'><body style='font-family:Segoe UI,Arial;text-align:center;"
             "margin-top:15%'><h2>✅ Listo</h2><p>Ya puedes cerrar esta pestaña y volver a la aplicación."
             "</p></body></html>")
PAGINA_ERROR = ("<html><meta charset='utf-8'><body style='font-family:Segoe UI,Arial;text-align:center;"
                "margin-top:15%'><h2>No se pudo iniciar sesión</h2><p>Vuelve a la aplicación para ver el "
                "motivo.</p></body></html>")


# ---------- credenciales del cliente (google_client.json) ----------
def _ruta_cliente():
    return configuracion.BASE / "google_client.json"


def _leer_cliente(ruta):
    try:
        datos = json.loads(Path(ruta).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ErrorOAuth("Falta el archivo de credenciales de Google. Cárgalo en la pestaña Configuración.")
    except ValueError:
        raise ErrorOAuth("El archivo de credenciales no es un JSON válido.")
    if "web" in datos and "installed" not in datos:
        raise ErrorOAuth("Esas credenciales son de tipo 'Aplicación web'. Crea unas de tipo "
                         "'Aplicación de escritorio' en Google Cloud.")
    cliente = datos.get("installed", datos)
    if not cliente.get("client_id"):
        raise ErrorOAuth("El archivo no contiene un client_id. ¿Descargaste el JSON correcto?")
    return cliente


def cliente_cargado():
    try:
        _leer_cliente(_ruta_cliente())
        return True
    except ErrorOAuth:
        return False


def instalar_cliente(origen):
    _leer_cliente(origen)  # valida antes de copiar
    shutil.copyfile(origen, _ruta_cliente())


# ---------- HTTP ----------
def _post_form(url, datos):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(datos).encode("utf-8"),
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            texto = r.read().decode("utf-8")
            return json.loads(texto) if texto.strip() else {}
    except urllib.error.HTTPError as e:
        try:
            cuerpo = json.loads(e.read().decode("utf-8"))
        except Exception:
            cuerpo = {}
        if cuerpo.get("error") == "invalid_grant":
            raise SesionExpirada("La sesión de Google venció o fue revocada. Inicia sesión de nuevo.")
        raise ErrorOAuth(f"Google respondió: {cuerpo.get('error_description') or cuerpo.get('error') or e.code}")
    except urllib.error.URLError as e:
        raise ErrorOAuth(f"No se pudo conectar con Google ({e.reason}).")


def _get_json(url, token):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.URLError as e:
        raise ErrorOAuth(f"No se pudo consultar tu cuenta de Google ({getattr(e, 'reason', e)}).")


# ---------- inicio de sesión ----------
def _pkce():
    verificador = secrets.token_urlsafe(64)[:100]
    desafio = base64.urlsafe_b64encode(hashlib.sha256(verificador.encode()).digest()).rstrip(b"=").decode()
    return verificador, desafio


class _Manejador(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        cuerpo = b""
        if "code" in q or "error" in q:
            self.server.respuesta = {k: v[0] for k, v in q.items()}
            cuerpo = (PAGINA_OK if "code" in q else PAGINA_ERROR).encode("utf-8")
        self.send_response(200 if cuerpo else 204)
        if cuerpo:
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        if cuerpo:
            self.wfile.write(cuerpo)

    def log_message(self, *a):
        pass


def iniciar_sesion(aviso=print, abrir=webbrowser.open, timeout=180):
    """Abre el navegador, espera el permiso y guarda la sesión. Devuelve el correo de la cuenta."""
    cliente = _leer_cliente(_ruta_cliente())
    verificador, desafio = _pkce()
    estado = secrets.token_urlsafe(16)
    servidor = http.server.HTTPServer(("127.0.0.1", 0), _Manejador)
    servidor.respuesta, servidor.timeout = None, 1
    redirect = f"http://127.0.0.1:{servidor.server_address[1]}/"
    url = AUTH_URL + "?" + urllib.parse.urlencode({
        "client_id": cliente["client_id"], "redirect_uri": redirect, "response_type": "code",
        "scope": SCOPES, "code_challenge": desafio, "code_challenge_method": "S256",
        "state": estado, "access_type": "offline", "prompt": "consent"})
    aviso("Se abrirá tu navegador para iniciar sesión con Google...")
    try:
        if not abrir(url):
            aviso(f"No pude abrir el navegador. Copia este enlace en él: {url}")
        limite = time.time() + timeout
        while servidor.respuesta is None and time.time() < limite:
            servidor.handle_request()
    finally:
        servidor.server_close()

    r = servidor.respuesta
    if r is None:
        raise ErrorOAuth("Se acabó el tiempo de espera. Vuelve a intentarlo.")
    if "error" in r:
        if r["error"] == "access_denied":
            raise ErrorOAuth("Google no permitió el acceso. Revisa que tu correo esté agregado como "
                             "usuario de prueba en Google Cloud (ver GUIA_APP.md).")
        raise ErrorOAuth(f"Google devolvió un error: {r['error']}")
    if r.get("state") != estado:
        raise ErrorOAuth("La respuesta de Google no es válida (state distinto). Intenta de nuevo.")

    datos = {"code": r["code"], "client_id": cliente["client_id"], "redirect_uri": redirect,
             "grant_type": "authorization_code", "code_verifier": verificador}
    if cliente.get("client_secret"):
        datos["client_secret"] = cliente["client_secret"]
    tok = _post_form(TOKEN_URL, datos)
    if SCOPE_CORREO not in tok.get("scope", ""):
        raise ErrorOAuth("No diste permiso para leer el correo. Inicia sesión de nuevo y deja marcada "
                         "esa casilla.")
    if not tok.get("refresh_token"):
        raise ErrorOAuth("Google no entregó el permiso de larga duración. Quita el acceso anterior en "
                         "myaccount.google.com/permissions y vuelve a intentarlo.")
    email = _get_json(USERINFO_URL, tok["access_token"]).get("email")
    if not email:
        raise ErrorOAuth("No pude obtener el correo de tu cuenta de Google.")
    configuracion.guardar_secreto(f"google_refresh:{email}", tok["refresh_token"])
    _CACHE[email] = (tok["access_token"], time.time() + int(tok.get("expires_in", 3600)))
    configuracion.actualizar(usuario=email, proveedor="gmail", autenticacion="oauth")
    return email


def sesion_guardada(email):
    return bool(email and configuracion.obtener_secreto(f"google_refresh:{email}"))


def obtener_access_token(email):
    """Devuelve un token de acceso vigente, renovándolo con la sesión guardada si hace falta."""
    token, vence = _CACHE.get(email, (None, 0))
    if token and vence - 60 > time.time():
        return token
    refresh = configuracion.obtener_secreto(f"google_refresh:{email}")
    if not refresh:
        raise SesionExpirada("No hay una sesión de Google guardada. Inicia sesión en la aplicación.")
    cliente = _leer_cliente(_ruta_cliente())
    datos = {"client_id": cliente["client_id"], "grant_type": "refresh_token", "refresh_token": refresh}
    if cliente.get("client_secret"):
        datos["client_secret"] = cliente["client_secret"]
    r = _post_form(TOKEN_URL, datos)
    _CACHE[email] = (r["access_token"], time.time() + int(r.get("expires_in", 3600)))
    return r["access_token"]


def cerrar_sesion(email):
    refresh = configuracion.obtener_secreto(f"google_refresh:{email}")
    if refresh:
        try:
            _post_form(REVOKE_URL, {"token": refresh})  # le quita el permiso al bot en Google
        except Exception:
            pass
    configuracion.eliminar_secreto(f"google_refresh:{email}")
    _CACHE.pop(email, None)
    cfg = configuracion.cargar()
    for k in ("usuario", "autenticacion"):
        cfg.pop(k, None)
    configuracion.guardar(cfg)
