#!/usr/bin/env python3
"""
Conector de buzón (IMAP) para el bot detector de correos sospechosos.
Lee correos de Gmail / Outlook / Yahoo / otro servidor IMAP, los analiza con detector.py,
genera reportes (incluido el Excel) y avisa por Telegram si hay alertas.

Ejemplos:
  python bot_imap.py --proveedor gmail --usuario tucorreo@gmail.com            # una revisión
  python bot_imap.py --proveedor gmail --usuario tucorreo@gmail.com --vigilar 5  # automático (terminal)
  python bot_imap.py --tarea                                                    # usado por la tarea programada
  python bot_imap.py --proveedor outlook --usuario tucorreo@outlook.com --client-id TU_ID

Seguridad:
  - La clave NO se guarda en el código: se pide por teclado o se toma del Administrador de
    credenciales de Windows (después de ejecutar configurar.py).
  - Por defecto SOLO LEE (BODY.PEEK no marca los correos como leídos).
  - Solo con --mover, los PHISHING se copian a la carpeta "Cuarentena_Bot" y salen de la bandeja.
"""
import os
import sys
from pathlib import Path

# En Windows con Anaconda, un python lanzado sin activar el entorno (por ejemplo desde el
# Programador de tareas) necesita estas carpetas para cargar SSL. Debe hacerse ANTES de importar imaplib.
if os.name == "nt":
    _py = Path(sys.executable).parent
    for _sub in ("Library/bin", "Library/mingw-w64/bin", "DLLs", "Scripts"):
        _d = _py / _sub
        if _d.exists():
            os.environ["PATH"] = f"{_d};{os.environ.get('PATH', '')}"
            try:
                os.add_dll_directory(str(_d))
            except (AttributeError, OSError):
                pass

import argparse, imaplib, json, getpass, time, traceback
from datetime import datetime

import configuracion
import detector
import google_oauth
import notificador
import historial
import respuesta_automatica

SERVIDORES = {
    "gmail": "imap.gmail.com",
    "outlook": "outlook.office365.com",
    "yahoo": "imap.mail.yahoo.com",
}
CARPETA_CUARENTENA = "Cuarentena_Bot"


def token_outlook(client_id):
    """Outlook/Hotmail exigen OAuth2 (ya no aceptan clave). Requiere: pip install msal"""
    try:
        import msal
    except ImportError:
        sys.exit("Para Outlook instala msal:  pip install msal")
    app = msal.PublicClientApplication(
        client_id, authority="https://login.microsoftonline.com/consumers")
    flujo = app.initiate_device_flow(
        scopes=["https://outlook.office.com/IMAP.AccessAsUser.All"])
    if "user_code" not in flujo:
        sys.exit(f"No se pudo iniciar el login de Microsoft: {flujo}")
    print(flujo["message"])  # indica la URL y el código para iniciar sesión
    res = app.acquire_token_by_device_flow(flujo)
    if "access_token" not in res:
        sys.exit(f"Login fallido: {res.get('error_description', res)}")
    return res["access_token"]


def conectar(args, clave=None):
    servidor = args.servidor or SERVIDORES.get(args.proveedor)
    if not servidor:
        sys.exit("Indica --proveedor (gmail/outlook/yahoo) o --servidor")
    imap = imaplib.IMAP4_SSL(servidor, 993)
    if getattr(args, "oauth", False):  # inicio de sesión con Google: sin contraseña de aplicación
        token = google_oauth.obtener_access_token(args.usuario)
        cadena = f"user={args.usuario}\x01auth=Bearer {token}\x01\x01".encode()
        imap.authenticate("XOAUTH2", lambda _: cadena)
    elif args.proveedor == "outlook":
        if not args.client_id:
            sys.exit("Outlook requiere --client-id (ver GUIA_CONEXION.md)")
        token = token_outlook(args.client_id)
        cadena = f"user={args.usuario}\x01auth=Bearer {token}\x01\x01".encode()
        imap.authenticate("XOAUTH2", lambda _: cadena)
    else:
        imap.login(args.usuario, (clave or "").replace(" ", ""))
    return imap


def mover_a_cuarentena(imap, uid):
    """Copia a Cuarentena_Bot y, solo si la copia fue exitosa, quita de INBOX."""
    imap.create(CARPETA_CUARENTENA)  # si ya existe, IMAP responde NO (se ignora)
    estado, _ = imap.uid("COPY", uid, CARPETA_CUARENTENA)
    if estado != "OK":
        return False
    imap.uid("STORE", uid, "+FLAGS", "(\\Deleted)")
    imap.expunge()
    return True


def _debe_mover(args):
    """Se mueve el phishing a Cuarentena_Bot si se pidió (--mover) o si la respuesta automática está encendida."""
    return bool(args.mover or respuesta_automatica.activa(args))


def obtener_uids(imap, args):
    imap.select(args.carpeta, readonly=not _debe_mover(args))
    _, datos = imap.uid("SEARCH", None, "UNSEEN" if args.solo_no_leidos else "ALL")
    return [int(u) for u in datos[0].split()]


def analizar_uids(imap, uids, args, base):
    cuarentena = base / "cuarentena"
    resultados = []
    for uid in uids:
        try:
            _, partes = imap.uid("FETCH", str(uid), "(BODY.PEEK[])")
            crudo = next(p[1] for p in partes if isinstance(p, tuple))
            r = detector.analizar_bytes(crudo, f"uid_{uid}.eml")
            r["id"] = f"{args.usuario}|{args.carpeta}|{uid}"  # evita filas repetidas en el Excel
            r["accion_automatica"] = "Ninguna"
            r["acciones"] = []
            if r["veredicto"] != "LEGÍTIMO":
                cuarentena.mkdir(exist_ok=True)
                (cuarentena / r["archivo"]).write_bytes(crudo)  # evidencia local
                r["accion_automatica"] = "Copia local en cuarentena/"
                r["acciones"].append("Copia de evidencia guardada en cuarentena/.")
                if _debe_mover(args) and r["veredicto"] == "PHISHING":
                    ok = mover_a_cuarentena(imap, str(uid))
                    r["accion_automatica"] += (f" + movido a {CARPETA_CUARENTENA} en el buzón"
                                               if ok else " (no se pudo mover en el buzón)")
                    r["acciones"].append(f"Movido a la carpeta {CARPETA_CUARENTENA} del buzón." if ok else
                                         "No se pudo mover en el buzón: el correo sigue en la bandeja.")
                    r["movido_auto"] = bool(ok)
            resultados.append(r)
            detector.imprimir(r)
        except Exception as e:
            print(f"\n⚠️  No se pudo analizar el correo {uid}: {e}")
    return resultados


def registrar_alertas(resultados, base):
    """Deja un renglón por cada correo no legítimo en reportes/alertas.log. Devuelve esos correos."""
    malos = [r for r in resultados if r["veredicto"] != "LEGÍTIMO"]
    if not malos:
        return malos
    (base / "reportes").mkdir(exist_ok=True)
    with open(base / "reportes" / "alertas.log", "a", encoding="utf-8") as f:
        for r in malos:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} | {r['veredicto']} | "
                    f"{r['puntaje']}/100 | {r['remitente']} | {r['archivo']}\n")
    campana = "\a" if sys.stdout and sys.stdout.isatty() else ""
    print(f"{campana}🚨 ALERTA: {len(malos)} correo(s) no legítimo(s). Detalle en reportes/alertas.log")
    return malos


def una_pasada(args, clave, base, estado, usar_estado):
    """Se conecta, analiza lo pendiente y se desconecta. Devuelve (resultados, es_la_primera_vez)."""
    imap = conectar(args, clave)
    try:
        todos = obtener_uids(imap, args)
        ultimo = estado.get(args.carpeta) if usar_estado else None
        nuevos = todos[-args.cantidad:] if ultimo is None else [u for u in todos if u > ultimo]
        if nuevos:
            print(f"Revisando {len(nuevos)} correo(s) de {args.carpeta}...")
        resultados = analizar_uids(imap, nuevos, args, base) if nuevos else []
        if usar_estado and todos:
            estado[args.carpeta] = max(todos)
        return resultados, ultimo is None
    finally:
        try:
            imap.logout()
        except Exception:
            pass


def procesar_resultados(resultados, inicial, args, base):
    """Guarda los reportes (Excel, JSON, alertas) y avisa por Telegram de lo sospechoso."""
    if resultados:
        incidentes = respuesta_automatica.aplicar(  # contención y erradicación de verdad
            resultados, base, auto=respuesta_automatica.activa(args),
            fuente=getattr(args, "fuente", "imap"), carpeta_eml=getattr(args, "carpeta_eml", None),
            usuario=getattr(args, "usuario", None) or configuracion.cargar().get("usuario", ""))
        detector.guardar_reportes(resultados, base / "reportes")
        historial.registrar(resultados, base)
        malos = registrar_alertas(resultados, base)
        aviso = None
        if malos and getattr(args, "notificar", True):
            aviso = notificador.notificar(malos, total=len(resultados), inicial=inicial)
        respuesta_automatica.registrar(incidentes, base, aviso=aviso)
    else:
        print(f"[{datetime.now():%H:%M:%S}] Sin correos nuevos.")
        if (base / "reportes" / "excel_pendiente.jsonl").exists():
            detector.exportar_excel([], base / "reportes" / "reporte_correos.xlsx")  # reintenta lo pendiente


def ciclo(args, clave, base, estado, ruta_estado):
    """Una revisión del modo automático: analiza lo nuevo, guarda reportes y avisa.
    Devuelve (resultados, es_la_primera_vez)."""
    resultados, inicial = una_pasada(args, clave, base, estado, usar_estado=True)
    ruta_estado.write_text(json.dumps(estado), encoding="utf-8")
    procesar_resultados(resultados, inicial, args, base)
    return resultados, inicial


def redirigir_a_log(base):
    """En la tarea programada no hay terminal: todo lo que se imprime va a reportes/bot.log."""
    (base / "reportes").mkdir(exist_ok=True)
    ruta = base / "reportes" / "bot.log"
    if ruta.exists() and ruta.stat().st_size > 1_000_000:
        ruta.write_text("", encoding="utf-8")  # evita que el registro crezca sin límite
    sys.stdout = sys.stderr = open(ruta, "a", encoding="utf-8", buffering=1)
    print(f"\n===== {datetime.now():%Y-%m-%d %H:%M:%S} =====")


def main():
    ap = argparse.ArgumentParser(description="Bot detector de phishing conectado a un buzón IMAP")
    ap.add_argument("--proveedor", choices=list(SERVIDORES), default="gmail")
    ap.add_argument("--servidor", help="Servidor IMAP propio (si no usas los de arriba)")
    ap.add_argument("--usuario", help="Tu correo completo")
    ap.add_argument("--carpeta", default="INBOX")
    ap.add_argument("--cantidad", type=int, default=20,
                    help="Cuántos correos recientes revisar (en modo automático, solo la primera vez)")
    ap.add_argument("--solo-no-leidos", action="store_true")
    ap.add_argument("--mover", action="store_true",
                    help="Mover los PHISHING a la carpeta Cuarentena_Bot del buzón")
    ap.add_argument("--vigilar", type=float, metavar="MINUTOS",
                    help="Modo automático en la terminal: revisa correos nuevos cada X minutos (Ctrl+C para detener)")
    ap.add_argument("--tarea", action="store_true",
                    help="Modo tarea programada: una revisión de los correos nuevos, sin terminal (usa configurar.py)")
    ap.add_argument("--config", action="store_true",
                    help="Toma el correo y las claves guardadas con configurar.py o con la aplicación")
    ap.add_argument("--oauth", action="store_true",
                    help="Usa la sesión de Google iniciada en la aplicación (sin contraseña de aplicación)")
    ap.add_argument("--estado", help="Archivo donde se recuerda el último correo revisado")
    ap.add_argument("--client-id", help="ID de aplicación de Azure (solo Outlook)")
    args = ap.parse_args()
    base = configuracion.BASE

    if args.tarea:
        redirigir_a_log(base)
        args.config = True
    if args.config:
        cfg = configuracion.cargar()
        args.usuario = args.usuario or cfg.get("usuario")
        args.proveedor = "gmail"
        args.oauth = args.oauth or cfg.get("autenticacion") == "oauth"
        args.notificar = cfg.get("alertas_telegram", True)
        if not args.usuario:
            sys.exit("Primero inicia sesión en la aplicación (app.py) o ejecuta:  python configurar.py")
    if not args.usuario:
        ap.error("falta --usuario (o ejecuta configurar.py y usa --config)")

    clave = None
    if args.proveedor == "outlook":
        if args.vigilar or args.tarea:
            sys.exit("El modo automático aún no está disponible para Outlook (OAuth2).")
    elif args.oauth:
        if not google_oauth.sesion_guardada(args.usuario):
            sys.exit("No hay sesión de Google guardada. Inicia sesión en la aplicación (app.py).")
    elif args.config:
        clave = configuracion.obtener_secreto(f"gmail:{args.usuario}")
        if not clave:
            sys.exit("No hay contraseña guardada. Ejecuta:  python configurar.py")
    else:
        clave = os.environ.get("BOT_CLAVE") or getpass.getpass(
            "Contraseña de aplicación (no se muestra): ")

    ruta_estado = Path(args.estado) if args.estado else base / "estado_vigilancia.json"

    # ---- tarea programada: una sola pasada, sin preguntas ----
    if args.tarea:
        try:
            estado = json.loads(ruta_estado.read_text(encoding="utf-8"))
        except Exception:
            estado = {}
        try:
            ciclo(args, clave, base, estado, ruta_estado)
        except google_oauth.ErrorOAuth as e:
            print(f"⚠️  {e}")
            sys.exit(1)
        except Exception:
            traceback.print_exc()  # queda en reportes/bot.log
            sys.exit(1)
        return

    # ---- una sola revisión manual ----
    if not args.vigilar:
        try:
            resultados, _ = una_pasada(args, clave, base, {}, usar_estado=False)
        except imaplib.IMAP4.error as e:
            sys.exit(f"No se pudo iniciar sesión: {e}\n"
                     "Revisa la contraseña de aplicación / IMAP habilitado (ver GUIA_CONEXION.md).")
        except google_oauth.ErrorOAuth as e:
            sys.exit(str(e))
        except OSError as e:
            sys.exit(f"No se pudo conectar al servidor: {e}")
        detector.guardar_reportes(resultados, base / "reportes")
        resumen = {v: sum(r["veredicto"] == v for r in resultados) for v in detector.PLAYBOOK}
        print(f"\nResumen: {resumen}")
        print("Reportes guardados en reportes/ (reporte.json, reporte.md y reporte_correos.xlsx)")
        return

    # ---- modo automático en la terminal ----
    minutos = max(1.0, args.vigilar)
    try:
        estado = json.loads(ruta_estado.read_text(encoding="utf-8"))
    except Exception:
        estado = {}
    print(f"Modo automático: revisando {args.carpeta} cada {minutos:g} min. Ctrl+C para detener.")
    primera = True
    try:
        while True:
            try:
                ciclo(args, clave, base, estado, ruta_estado)
            except imaplib.IMAP4.error as e:
                if primera:
                    sys.exit(f"No se pudo iniciar sesión: {e}\n"
                             "Revisa la contraseña de aplicación / IMAP habilitado (ver GUIA_CONEXION.md).")
                print(f"[{datetime.now():%H:%M:%S}] Error de IMAP: {e}. Se reintenta en el próximo ciclo.")
            except google_oauth.ErrorOAuth as e:
                sys.exit(str(e))
            except OSError as e:
                print(f"[{datetime.now():%H:%M:%S}] Sin conexión: {e}. Se reintenta en el próximo ciclo.")
            primera = False
            time.sleep(minutos * 60)
    except KeyboardInterrupt:
        print("\nModo automático detenido.")


if __name__ == "__main__":
    main()
