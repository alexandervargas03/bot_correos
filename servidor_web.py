#!/usr/bin/env python3
"""
Panel web del bot (centro de operaciones de seguridad).

Levanta un servidor local (solo accesible desde este computador) y abre el panel en una ventana
sin barras de navegador. Usa el detector real: puedes arrastrar un correo .eml al panel y se analiza
al instante, o lanzar la simulación de un ataque con los correos de ejemplo.

Uso:   python servidor_web.py          (o doble clic en iniciar_panel.pyw)
       python servidor_web.py --sin-navegador
"""
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import acciones
import clasificacion
import configuracion
import demo_ir
import detector
import explicador
import notificador
import respuesta_telegram

PUERTO = 8765
WEB = Path(__file__).resolve().parent / "web"
if getattr(sys, "frozen", False):
    WEB = configuracion.BASE / "web"
MAX_EML = 5 * 1024 * 1024  # 5 MB

_casos = []          # correos de ejemplo ya analizados
_eventos = []        # toques de botones recibidos desde el celular
_candado = threading.Lock()

TOKEN = secrets.token_urlsafe(24)  # solo la página servida por este programa puede pedir acciones
_servidor = None
_ultimo_sondeo = 0.0
_al_actuar = None
_candado_acciones = threading.Lock()


def _publico(r, ms=None):
    ms = ms if ms is not None else r.get("_ms")
    """Resultado del detector en forma lista para el panel."""
    return {
        "id": r.get("id", r["archivo"]), "archivo": r["archivo"], "remitente": r["remitente"],
        "nombre": r.get("nombre", ""), "asunto": r["asunto"], "puntaje": r["puntaje"],
        "veredicto": r["veredicto"], "hallazgos": r["hallazgos"], "nota": r.get("nota", ""),
        "plan": [{"fase": f, "texto": t, "tipo": k} for f, t, k in demo_ir.plan_demo(r)],
        "ms": ms, "claves": r.get("claves", []),
        "tipos": [clasificacion.etiqueta(t) for t in clasificacion.clasificar(r.get("claves", []))],
        "desglose": [{"nombre": explicador.nombre_senal(d["clave"]), "puntos": d["puntos"], "detalle": d["detalle"]}
                     for d in r.get("desglose", [])][:6],
        "bruto": r.get("puntaje_bruto", r["puntaje"]),
        "que_hacer": explicador.explicar(r)["que_hacer"],
    }


def _al_recibir_evento(texto):
    with _candado:
        _eventos.append({"n": len(_eventos) + 1, "texto": texto, "hora": time.strftime("%H:%M:%S")})


def cargar_ejemplos():
    """Analiza los correos de ejemplo con el detector real y mide cuánto tarda cada uno."""
    del _casos[:]
    carpeta = configuracion.BASE / "correos_prueba"  # los avanzados (fraude de pago, dominio casi igual) van al final
    for ruta in sorted(carpeta.glob("*.eml")) + sorted((carpeta / "avanzados").glob("*.eml")):
        r, ms = _tiempo_analisis(ruta.read_bytes(), ruta.name)
        r["_ms"] = ms
        _casos.append(r)


def _tiempo_analisis(datos, nombre):
    t = time.perf_counter()
    r = detector.analizar_bytes(datos, nombre)
    return r, round((time.perf_counter() - t) * 1000, 1)


class Manejador(BaseHTTPRequestHandler):
    server_version = "AEGIS"

    def log_message(self, *a):  # sin ruido en la consola
        pass

    def _json(self, datos, codigo=200):
        cuerpo = json.dumps(datos, ensure_ascii=False).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(cuerpo)

    def _local(self):
        """Rechaza peticiones que no vengan de este mismo computador (protege contra páginas externas)."""
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def do_GET(self):
        if not self._local():
            return self._json({"error": "no permitido"}, 403)
        ruta = self.path.split("?")[0]
        if ruta == "/api/casos":
            return self._json({"casos": [_publico(r) for r in _casos],
                               "telegram": bool(notificador.credenciales_telegram()),
                               "reglas": len(detector.PUNTOS)})
        if ruta == "/api/eventos":
            try:
                desde = int(self.path.split("desde=")[1])
            except (IndexError, ValueError):
                desde = 0
            with _candado:
                return self._json({"eventos": [e for e in _eventos if e["n"] > desde]})
        if ruta == "/api/reales":
            global _ultimo_sondeo
            _ultimo_sondeo = time.time()
            return self._json({"correos": acciones.listar()})
        archivo = "index.html" if ruta in ("/", "/index.html") else ruta.lstrip("/")
        destino = (WEB / archivo).resolve()
        if WEB.resolve() not in destino.parents or not destino.is_file():
            return self._json({"error": "no encontrado"}, 404)
        tipos = {".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript",
                 ".svg": "image/svg+xml"}
        datos = destino.read_bytes()
        if destino.name == "revision.html":
            datos = datos.replace(b"__TOKEN__", TOKEN.encode())
        self.send_response(200)
        self.send_header("Content-Type", tipos.get(destino.suffix, "application/octet-stream"))
        self.send_header("Content-Length", str(len(datos)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(datos)

    def do_POST(self):
        if not self._local():
            return self._json({"error": "no permitido"}, 403)
        largo = int(self.headers.get("Content-Length") or 0)
        if largo > MAX_EML:
            return self._json({"error": "archivo demasiado grande (máx. 5 MB)"}, 413)
        cuerpo = self.rfile.read(largo)
        ruta = self.path.split("?")[0]
        if ruta == "/api/cerrado":
            global _ultimo_sondeo
            _ultimo_sondeo = 0.0
            return self._json({"ok": True})
        if ruta == "/api/accion":
            if not secrets.compare_digest((self.headers.get("X-Token") or "").encode(), TOKEN.encode()):
                return self._json({"error": "no permitido"}, 403)
            try:
                pedido = json.loads(cuerpo)
                with _candado_acciones:
                    texto = acciones.ejecutar(str(pedido["id"]), str(pedido["accion"]))
            except acciones.ErrorAccion as e:
                return self._json({"error": str(e)})
            except Exception as e:
                return self._json({"error": f"No se pudo completar ({type(e).__name__}: {str(e)[:120]})."})
            if _al_actuar:
                _al_actuar(texto)
            return self._json({"texto": texto})
        if ruta == "/api/analizar":
            nombre = Path(unquote(self.headers.get("X-Nombre", "correo.eml"))).name[:80] or "correo.eml"
            try:
                r, ms = _tiempo_analisis(cuerpo, nombre)
            except Exception as e:
                return self._json({"error": f"no se pudo analizar el correo ({type(e).__name__})"}, 400)
            r["id"] = nombre
            return self._json(_publico(r, ms))
        if ruta == "/api/alerta":
            try:
                i = int(json.loads(cuerpo or b"{}").get("indice"))
                r = _casos[i]
            except Exception:
                return self._json({"error": "caso inválido"}, 400)
            ok = respuesta_telegram.enviar_alerta(r, demo=True)
            return self._json({"enviada": bool(ok)})
        return self._json({"error": "no encontrado"}, 404)


def abrir_ventana(url):
    """Abre el panel como aplicación (sin barra de direcciones) si hay Edge o Chrome; si no, el navegador."""
    candidatos = []
    if os.name == "nt":
        for base in (os.environ.get("PROGRAMFILES(X86)"), os.environ.get("PROGRAMFILES"),
                     os.environ.get("LOCALAPPDATA")):
            if base:
                candidatos += [Path(base) / "Microsoft/Edge/Application/msedge.exe",
                               Path(base) / "Google/Chrome/Application/chrome.exe"]
    else:
        candidatos = [Path(p) for p in (shutil.which("google-chrome"), shutil.which("chromium"),
                                        shutil.which("microsoft-edge")) if p]
    for exe in candidatos:
        if exe.exists():
            try:
                subprocess.Popen([str(exe), f"--app={url}", "--start-maximized"])
                return
            except OSError:
                pass
    webbrowser.open(url)


def iniciar_en_hilo(al_actuar=None, candado=None):
    """Arranca el panel dentro de la aplicación (una sola vez) y devuelve su dirección."""
    global _servidor, _al_actuar, _candado_acciones
    _al_actuar = al_actuar
    _candado_acciones = candado or _candado_acciones
    if _servidor is None:
        cargar_ejemplos()
        _servidor = ThreadingHTTPServer(("127.0.0.1", PUERTO), Manejador)  # OSError si el puerto está ocupado
        _servidor.daemon_threads = True
        threading.Thread(target=_servidor.serve_forever, daemon=True).start()
        respuesta_telegram.suscribir(_al_recibir_evento)
    return f"http://127.0.0.1:{_servidor.server_address[1]}/revision.html"


def pagina_abierta():
    """¿Hay una ventana del panel mostrando los correos? (la página consulta cada pocos segundos)"""
    return time.time() - _ultimo_sondeo < 70  # margen: el navegador frena las pestañas ocultas


def main():
    cargar_ejemplos()
    respuesta_telegram.suscribir(_al_recibir_evento)
    respuesta_telegram.iniciar_escucha()
    try:
        servidor = ThreadingHTTPServer(("127.0.0.1", PUERTO), Manejador)
    except OSError:
        print(f"El puerto {PUERTO} ya está en uso: probablemente el panel ya está abierto.")
        abrir_ventana(f"http://127.0.0.1:{PUERTO}/")
        return
    url = f"http://127.0.0.1:{PUERTO}/"
    print(f"Panel disponible en {url}  (Ctrl+C para cerrar)")
    if "--sin-navegador" not in sys.argv:
        threading.Timer(0.6, abrir_ventana, args=(url,)).start()
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        respuesta_telegram.detener_escucha()
        servidor.server_close()


if __name__ == "__main__":
    main()
